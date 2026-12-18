package egress

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The PostgreSQL wire protocol, which is the first protocol egress brokers a
// session on. What is protocol-independent about a session — where it goes,
// whether it may be opened, the record of it — is in session.go; this file is
// only the handshake, and the next fork's file is only its own.
//
// THE CALLER'S TOKEN ARRIVES AS THE PASSWORD. A postgres client has one field
// for a secret, so that is the field the IAM access token travels in, and it is
// verified by the same Verifier that guards every other route: same issuer,
// same audience, same expiry, same refusal carrying no detail. The caller's
// DATABASE_URL therefore holds an identity that expires rather than a database
// password that does not, and the database's own password — where there is one
// — stays in custody and is attached here.
//
// Egress terminates the client's authentication and performs the far end's
// itself. Those are two different conversations and nothing is passed between
// them: the token never leaves this process, and the credential never reaches
// the caller.
//
// pgproto3 is used as a codec and not as a reader. Its own reader fills a
// buffer that may reach past the message it was asked for, and after the
// handshake every byte read here is a byte the far end never sees — a failure
// that looks like anything but a broker that read ahead. So the frames are read
// exactly, and pgproto3 decodes and encodes them.

// What a client can ask for before it says who it is. The three are the
// protocol's own reserved version numbers.
const (
	sslAsked    = 80877103
	gssAsked    = 80877104
	cancelAsked = 80877102
)

// How much of a message egress will read while it is still deciding. The first
// is libpq's own limit on a startup packet; the second is generous for an
// access token and far short of anything worth buffering.
const (
	startupMost = 10000
	messageMost = 16 << 10
)

// errCancel is a client asking to cancel a running query.
//
// Egress does not forward one, and that follows from holding nothing rather
// than from an oversight. A cancel arrives on a NEW connection carrying no
// authorization at all — the protocol protects it with the secret the far end
// issued — so honouring one means keeping a table of live sessions keyed on a
// value an unidentified caller supplies, and then dialling that session's
// origin again, which for a database that is not ours means keeping its
// credential for the length of the session. Both are things this service
// deliberately does not have.
//
// What a client loses is one round of Ctrl-C; closing the connection still
// stops the query, because the far end ends a backend whose client has gone.
var errCancel = errors.New("egress: cancel is not brokered")

// postgres brokers one client connection for as long as it lasts.
func (s *Server) postgres(c net.Conn) {
	defer func() { _ = c.Close() }()

	// FIRST, because a refusal is a write and a write to a client that is not
	// reading blocks. Until the client has identified itself it is nobody's to
	// bill either, so it does not get to hold a connection open on the strength
	// of having opened one. Replaced by the token's own expiry once there is
	// one — see deadline.
	_ = c.SetDeadline(time.Now().Add(greeting))

	select {
	case s.room <- struct{}{}:
		defer func() { <-s.room }()
	default:
		refuse(c, "53300", "too many connections")
		return
	}

	start, err := hello(c)
	if err != nil {
		if errors.Is(err, errCancel) {
			s.log.Debug("cancel", "listen", s.cfg.Postgres)
		}
		return
	}
	if start.ProtocolVersion != pgproto3.ProtocolVersion30 {
		// The far end is spoken to in 3.0, so a client that asked for a later
		// minor version is told what it will get. Answering is what keeps a
		// newer client working; silence leaves it assuming it got what it asked
		// for.
		if err := say(c, &pgproto3.NegotiateProtocolVersion{}); err != nil {
			return
		}
	}

	token, err := password(c)
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), greeting)
	defer cancel()

	// The password field carries a bearer token, so it is spelled as one and
	// goes through the one verifier. There is no second one, and no second
	// thing a caller may present.
	p, err := s.verify.Verify(ctx, "Bearer "+token)
	if err != nil {
		s.log.Warn("refused",
			"decision", "deny", "destination", clip(start.Parameters["user"]),
			"principal", "anonymous", "database", clip(start.Parameters["database"]),
			"error", "not identified")
		refuse(c, "28000", "not identified")
		return
	}
	in := session{
		p:           p,
		base:        start.Parameters["user"],
		database:    start.Parameters["database"],
		destination: start.Parameters["user"],
	}
	if !s.limiter.admit(p.who()) {
		s.refused(in, errors.New("egress: too many sessions"))
		refuse(c, "53400", "too many sessions")
		return
	}
	releaseSession, ok := s.sessionFlights.acquire(p)
	if !ok {
		s.refused(in, errors.New("egress: too many sessions in flight"))
		refuse(c, "53300", "too many connections")
		return
	}
	defer releaseSession()

	at, scope, err := s.origin(ctx, p, in.base)
	if err != nil {
		s.refused(in, err)
		refuse(c, "28000", "no credential")
		return
	}
	in.scope = scope
	in.destination = sessionDestination(at, scope, in.base)

	up, err := s.connect(ctx, at, in, start.Parameters)
	if err != nil {
		s.refused(in, err)
		refuse(c, "08006", "the database did not answer")
		return
	}
	defer func() { _ = up.Conn.Close() }()

	if err := deadline(p, c, up.Conn); err != nil {
		s.refused(in, err)
		refuse(c, "28000", "not identified")
		return
	}
	if err := greet(c, up); err != nil {
		return
	}

	s.opened(in)
	started := time.Now()
	from, to := relay(c, up.Conn)
	s.closed(in, started, from, to)
}

// sessionDestination extracts the safe host:port or socket destination for an
// audit record without ever including user/password credentials from a sealed URL.
func sessionDestination(at, scope, base string) string {
	if scope == ScopeTrust {
		return at
	}
	if u, err := url.Parse(at); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}

// hello reads the client's startup, answering what a client asks before it.
func hello(c net.Conn) (*pgproto3.StartupMessage, error) {
	// libpq asks about GSSAPI and then about TLS before it says who it is, so
	// at most two of those precede a startup packet. A third is a client that
	// is never going to get to one.
	for range 3 {
		_, body, err := take(c, false, startupMost)
		if err != nil {
			return nil, err
		}
		if len(body) < 4 {
			return nil, errors.New("egress: a startup packet with no version")
		}
		switch binary.BigEndian.Uint32(body) {
		case sslAsked, gssAsked:
			// 'N' — not here. The leg from a caller to egress is a unix socket
			// or a link the operator trusts, and this is the same answer
			// postgres itself gives when it is not built to encrypt one.
			if _, err := c.Write([]byte{'N'}); err != nil {
				return nil, err
			}
		case cancelAsked:
			return nil, errCancel
		default:
			var m pgproto3.StartupMessage
			if err := m.Decode(body); err != nil {
				return nil, err
			}
			return &m, nil
		}
	}
	return nil, errors.New("egress: the client never said who it is")
}

// password asks for the secret and reads it. Cleartext, because what travels is
// a signed token that this process must read whole in order to verify it, and a
// challenge-response over it would prove possession of a value that already
// proves possession of itself.
func password(c net.Conn) (string, error) {
	if err := say(c, &pgproto3.AuthenticationCleartextPassword{}); err != nil {
		return "", err
	}
	kind, body, err := take(c, true, messageMost)
	if err != nil {
		return "", err
	}
	if kind != 'p' {
		return "", fmt.Errorf("egress: the client answered %q instead of a password", kind)
	}
	var m pgproto3.PasswordMessage
	if err := m.Decode(body); err != nil {
		return "", err
	}
	return m.Password, nil
}

// connect opens the far end and takes its connection over.
//
// The credential exists only inside this function and on the connection it
// makes. It is not returned, not logged, and taken out of every error that
// leaves here — a database quotes back the role it refused, and often enough
// the password with it.
func (s *Server) connect(ctx context.Context, at string, in session, asked map[string]string) (*pgconn.HijackedConn, error) {
	var host, user, secret string
	var port uint16
	database := in.database

	if in.scope == ScopeTrust {
		// A base of ours is an ADDRESS and not a connection: there is nobody to
		// be and nothing to prove. So what egress presents is the caller's
		// TENANT as the database role, and the base's own grants are a second
		// boundary under this one rather than one role standing in for every
		// tenant. A base that then asks for a password ends the session: there
		// is nothing to answer it with, and nowhere less guarded to look.
		var err error
		if host, port, err = where(at); err != nil {
			return nil, err
		}
		user = in.p.Org
	} else {
		// A database that is not ours is a whole connection URL, because that
		// is what a tenant holds and what they sealed. Only the parts that say
		// where and as whom are read: nothing else in it reaches a parser, so a
		// sealed record cannot ask this process to read a file, follow a
		// service definition or weaken the transport.
		u, err := url.Parse(at)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return nil, errors.New("egress: the origin is not a postgres URL")
		}
		host, user = u.Hostname(), u.User.Username()
		secret, _ = u.User.Password()
		port = 5432
		if named := u.Port(); named != "" {
			n, err := strconv.ParseUint(named, 10, 16)
			if err != nil || n == 0 {
				return nil, errors.New("egress: the origin names no port")
			}
			port = uint16(n)
		}
		if database == "" {
			database = strings.TrimPrefix(u.Path, "/")
		}
	}
	if user == "" {
		return nil, errors.New("egress: the origin names nobody to be")
	}

	// EVERY FIELD THAT DECIDES WHERE THE CREDENTIAL GOES IS WRITTEN HERE.
	// pgconn's parser reads PG* variables and a password file whenever a
	// setting is absent, and this process's environment is exactly where a
	// credential must not be found — the whole point of the service. So the
	// parse supplies the library's own private defaults, which is the only
	// thing it is asked for, and everything that matters is written over them.
	cfg, err := pgconn.ParseConfig("")
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	cfg.Host, cfg.Port, cfg.Database = host, port, database
	cfg.User, cfg.Password = user, secret
	cfg.RuntimeParams = carried(asked)
	cfg.ConnectTimeout = reach
	cfg.DialFunc = (&net.Dialer{Timeout: reach}).DialContext
	// One address, and it is the one named above. A fallback list is how libpq
	// spells "try it again without encryption", and a leg that quietly retries
	// unencrypted is not a weaker leg — it is the whole downgrade.
	cfg.Fallbacks = nil
	cfg.SSLNegotiation = "postgres"
	// 3.0 both ways, so what a client is greeted with is what the far end
	// actually agreed to.
	cfg.MinProtocolVersion, cfg.MaxProtocolVersion = "3.0", "3.0"
	cfg.ValidateConnect, cfg.AfterConnect = nil, nil
	cfg.OnNotice, cfg.OnNotification = nil, nil
	cfg.KerberosSrvName, cfg.KerberosSpn = "", ""
	cfg.TLSConfig = nil

	if in.scope != ScopeTrust {
		// An origin that is not ours may not name a socket on this host: that
		// is how a tenant would reach a co-located database as whoever this
		// process is. A URL cannot spell one today — a host is not a path, and
		// url.Parse refuses the percent-encoded form libpq accepts — so this
		// states the property rather than deriving it from that.
		if socket(host) {
			return nil, errors.New("egress: an origin that is not ours must name a host")
		}
		cfg.TLSConfig = &tls.Config{
			ServerName:       host,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
			RootCAs:          s.roots,
		}
		cfg.LookupFunc = s.lookup
	}

	to, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, scrub(err, secret)
	}
	if err := to.SyncConn(ctx); err != nil {
		_ = to.Close(ctx)
		return nil, scrub(err, secret)
	}
	up, err := to.Hijack()
	if err != nil {
		_ = to.Close(ctx)
		return nil, scrub(err, secret)
	}
	// Whatever the library read and has not handed back would be lost the
	// moment this becomes a relay, and a session missing its first bytes fails
	// in a way that points anywhere but here. It does not happen after a
	// synchronised connection; if it ever does, the session does not open.
	if n := up.Frontend.ReadBufferLen(); n > 0 {
		_ = up.Conn.Close()
		return nil, fmt.Errorf("egress: the database sent %d bytes the session cannot carry", n)
	}
	return up, nil
}

// greet finishes the handshake the client is waiting on, out of what the far
// end already said. The parameters, the backend key and the transaction status
// are the far end's own, so a client reads its server's encoding, time zone and
// version rather than a broker's idea of them.
func greet(to io.Writer, up *pgconn.HijackedConn) error {
	status := up.TxStatus
	if status == 0 {
		status = 'I'
	}
	out := []pgproto3.BackendMessage{&pgproto3.AuthenticationOk{}}
	for name, value := range up.ParameterStatuses {
		out = append(out, &pgproto3.ParameterStatus{Name: name, Value: value})
	}
	return say(to, append(out,
		&pgproto3.BackendKeyData{ProcessID: up.PID, SecretKey: up.SecretKey},
		&pgproto3.ReadyForQuery{TxStatus: status})...)
}

// carried is what of the client's startup travels to the far end.
//
// Everything the client asked for goes, except the three that are not the
// client's to choose: `user`, which egress writes because it is the identity it
// verified; `database`, which travels as its own field; and `replication`,
// because a connection that streams the write-ahead log is a copy of the
// database rather than a session on it, and nothing in a session's
// authorization says anything about that.
func carried(asked map[string]string) map[string]string {
	out := make(map[string]string, len(asked))
	for name, value := range asked {
		switch strings.ToLower(name) {
		case "user", "database", "replication":
			continue
		}
		out[name] = value
	}
	return out
}

// reachable resolves a host and returns only the addresses that are on the
// public internet.
//
// A database that is not ours is the one origin a caller decides, because its
// URL is theirs and they sealed it. Without this, enrolling one that names
// 127.0.0.1, this host's own network or 169.254.169.254 turns the broker into a
// tunnel to whatever answers there, spoken to as this process. Resolving once
// and returning only what passed also closes the other half of it: pgconn dials
// what this returned, so a name that answers differently a moment later is not
// the name that gets dialled.
func reachable(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !near(ip) {
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("egress: that address is not on the public internet")
	}
	return out, nil
}

// special4 is the IANA IPv4 Special-Purpose Address Registry (RFC 6890 and its
// updates), plus multicast.
var special4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	netip.MustParsePrefix("10.0.0.0/8"),      // private-use (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space, CGNAT (RFC 6598); Alibaba metadata 100.100.100.200
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback (RFC 1122)
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local (RFC 3927); the metadata endpoint 169.254.169.254
	netip.MustParsePrefix("172.16.0.0/12"),   // private-use (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890); Oracle metadata 192.0.0.192
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation, TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.31.196.0/24"), // AS112-v4 (RFC 7535)
	netip.MustParsePrefix("192.52.193.0/24"), // AMT (RFC 7450)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),  // private-use (RFC 1918)
	netip.MustParsePrefix("192.175.48.0/24"), // direct delegation AS112 (RFC 7534)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // documentation, TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation, TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast (RFC 5771)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (RFC 1112), with 255.255.255.255 limited broadcast (RFC 919)
}

// unicast6 is the block IANA allocates IPv6 global unicast from (RFC 4291 §2.4).
// Nothing outside it is public, which refuses ::, ::1, IPv4-compatible ::/96,
// NAT64 64:ff9b::/96 and 64:ff9b:1::/48, discard 100::/64, 5f00::/16,
// fc00::/7, fe80::/10, fec0::/10 and ff00::/8 without listing them.
var unicast6 = netip.MustParsePrefix("2000::/3")

// special6 is the IANA IPv6 Special-Purpose Address Registry inside 2000::/3.
var special6 = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"),         // IETF protocol assignments (RFC 2928): Teredo 2001::/32, anycast, benchmarking, AMT, AS112, ORCHID
	netip.MustParsePrefix("2001:db8::/32"),     // documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),         // 6to4 (RFC 3056), deprecated (RFC 7526)
	netip.MustParsePrefix("2620:4f:8000::/48"), // direct delegation AS112 (RFC 7534)
	netip.MustParsePrefix("3fff::/20"),         // documentation (RFC 9637)
}

// near reports whether an address is one this host can reach only because of
// where it sits — its own loopback, its own network, the link, CGNAT, or any
// prefix in the IANA IPv4 and IPv6 special-purpose registries (including NAT64
// 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32, and cloud metadata blocks).
func near(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a = a.Unmap()
	switch {
	case !a.IsValid() || a.Zone() != "":
		return true
	case a.Is4():
		return slices.ContainsFunc(special4, func(p netip.Prefix) bool { return p.Contains(a) })
	case !unicast6.Contains(a):
		return true
	}
	return slices.ContainsFunc(special6, func(p netip.Prefix) bool { return p.Contains(a) })
}

// take reads exactly one message and not a byte more. A startup packet carries
// its length and nothing else in front of it; every message after one carries a
// type byte first.
func take(from io.Reader, typed bool, most int) (byte, []byte, error) {
	var head [5]byte
	at := 0
	if typed {
		at = 1
	}
	if _, err := io.ReadFull(from, head[:at+4]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(head[at : at+4])
	if size < 4 || int(size) > most {
		return 0, nil, fmt.Errorf("egress: %d is not a message length", size)
	}
	body := make([]byte, size-4)
	if _, err := io.ReadFull(from, body); err != nil {
		return 0, nil, err
	}
	if !typed {
		return 0, body, nil
	}
	return head[0], body, nil
}

// say writes messages as one write, so a greeting or a refusal arrives whole.
func say(to io.Writer, out ...pgproto3.BackendMessage) error {
	var raw []byte
	for _, m := range out {
		var err error
		if raw, err = m.Encode(raw); err != nil {
			return err
		}
	}
	_, err := to.Write(raw)
	return err
}

// refuse tells the client why in the one way a postgres client understands, and
// says no more than every other route does. The difference between
// "no token", "wrong audience" and "expired" is an oracle for somebody
// assembling one, and none of it helps a caller that legitimately holds one.
func refuse(to io.Writer, code, why string) {
	_ = say(to, &pgproto3.ErrorResponse{
		Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: why,
	})
}

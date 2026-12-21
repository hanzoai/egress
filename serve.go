package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/ai/proxy"
	"hanzo.ai/fabric"
	"zap-proto.io/zip"
	"zap-proto.io/zip/middleware"
)

// Server is the running service. It holds no credential and no session; every
// value it keeps is either configuration or a bounded cache, so one replica is
// interchangeable with the next and a suspect one is deleted rather than
// investigated.
type Server struct {
	cfg         Config
	verify      *Verifier
	custody     *custody
	secretCache *SecretCache
	policy      atomic.Pointer[CompiledPolicy]
	audit       *AuditLog
	limiter     *limiter
	circuits    circuits
	fetcher     *http.Client
	relayer     *http.Client
	proxyClient *http.Client
	pqZAPClient *purePQZAPTransport
	tlsCfg      *tls.Config
	log         *slog.Logger
	app         *zip.App
	// room is how many brokered sessions this replica will hold at once. A
	// session is a connection at each end and a goroutine between them, and it
	// lasts as long as the caller keeps it — so unlike a call it needs a
	// ceiling on how many exist, not only on how fast they arrive.
	room chan struct{}
	// calls bounds how many dialect goroutines — active or abandoned past their
	// deadline — this replica holds at once, so a slow upstream cannot
	// accumulate unbounded goroutines retaining resolved credentials.
	calls chan struct{}
	// flights scopes concurrent in-flight broker calls by organization and
	// workload alongside the replica-wide ceiling, so one tenant or runaway
	// agent cannot exhaust all broker capacity.
	flights *flights
	// sessionFlights scopes concurrent brokered database sessions by
	// organization and workload alongside the replica-wide room ceiling.
	sessionFlights *flights
	// lookup resolves the host of a database that is not ours, and returns only
	// addresses this host would reach over the public internet. It is a field
	// for the reason the verifier's key fetch is one: a test supplies its own
	// so that what it exercises is the path and not a resolver.
	lookup func(context.Context, string) ([]string, error)
	// roots is what a database that is not ours proves itself against. Nil is
	// this host's own trust store, which is the only value that ships.
	roots *x509.CertPool
}

// New builds the service over a credential store. It refuses an incoherent
// configuration rather than starting with a hole in it.
func New(cfg Config, store Secrets, log *slog.Logger) (*Server, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	var tlsCfg *tls.Config
	if cfg.TLSCert != "" {
		var err error
		tlsCfg, err = loadPQTLSServerConfig(cfg.TLSCert, cfg.TLSKey, cfg.TLSCA)
		if err != nil {
			return nil, err
		}
	}
	var ps *PolicySet
	if cfg.Policy != nil {
		ps = cfg.Policy
	} else if cfg.PolicyFile != "" {
		var err error
		ps, err = LoadPolicyFile(cfg.PolicyFile)
		if err != nil {
			return nil, err
		}
	}
	secretCache := NewSecretCache(store, cfg.SecretTTL)
	compiledPolicy, err := CompilePolicy(ps, secretCache)
	if err != nil {
		return nil, err
	}
	var auditLog *AuditLog
	if cfg.AuditLog != "" {
		auditLog, err = OpenAuditLog(cfg.AuditLog)
		if err != nil {
			return nil, err
		}
	} else {
		auditLog = NewAuditLog(nil)
	}
	ver := NewVerifier(cfg.Issuer, cfg.Audience, cfg.JWKS, 5*time.Minute)
	if cfg.AllowLegacyClassicalCrypto || (ps != nil && ps.AllowLegacyClassicalCrypto) {
		ver.SetAllowLegacyClassicalCrypto(true)
		log.Warn("allow_legacy_classical_crypto enabled: accepting classical JWT algorithms alongside FIPS 204 MLDSA65")
	}
	needZAPPQJWKS := isZAPPQURL(cfg.JWKS)
	for _, entry := range cfg.WorkloadIssuers {
		if iss, jwksURL, ok := strings.Cut(entry, "="); ok {
			ver.AddIssuer(iss, jwksURL)
			if isZAPPQURL(jwksURL) {
				needZAPPQJWKS = true
			}
		} else {
			ver.AddIssuer(entry, "")
		}
	}
	var pqZAPClient *purePQZAPTransport
	if needZAPPQJWKS {
		pqZAPClient, err = newPurePQZAPTransport(cfg.TLSCert, cfg.TLSKey, cfg.TLSCA, nil)
		if err != nil {
			return nil, err
		}
		ver.SetHTTPClient(&http.Client{Timeout: 10 * time.Second, Transport: pqZAPClient})
	} else {
		ver.SetHTTPClient(fabric.HTTPClient(10 * time.Second))
	}
	maxInflight := cfg.Inflight
	if maxInflight <= 0 {
		maxInflight = inflight
	}
	maxInflightOrg := cfg.InflightOrg
	if maxInflightOrg <= 0 {
		maxInflightOrg = inflightOrg
	}
	maxInflightWho := cfg.InflightWho
	if maxInflightWho <= 0 {
		maxInflightWho = inflightWho
	}
	s := &Server{
		cfg:            cfg,
		verify:         ver,
		custody:        newCustody(store),
		secretCache:    secretCache,
		audit:          auditLog,
		limiter:        newLimiter(cfg.RPM),
		circuits:       circuits{by: map[string]*middleware.Breaker{}},
		pqZAPClient:    pqZAPClient,
		tlsCfg:         tlsCfg,
		log:            log,
		room:           make(chan struct{}, room),
		calls:          make(chan struct{}, maxInflight),
		flights:        newFlights(maxInflight, maxInflightOrg, maxInflightWho),
		sessionFlights: newFlights(room, roomOrg, roomWho),
		lookup:         reachable,
	}
	s.policy.Store(compiledPolicy)
	// The dialects make their provider call through one client hanzoai/ai
	// keeps as a package variable, and it holds nothing until a process puts
	// something there. Egress puts its own there: the outbound leg belongs to
	// the service that spends on it. Certificates are verified — an upstream
	// that cannot prove who it is does not get a credential, and there is no
	// configuration for deciding otherwise. The timeout is the call deadline,
	// which is also what stops an abandoned dialect: a dialect takes no
	// context, so without one it runs until the vendor gives up.
	//
	// The route is this process's too. Go's default transport reads
	// HTTP_PROXY and friends out of the environment, which would let whoever
	// writes the environment choose the far end of the connection that
	// carries a credential — the same decision the certificate check exists
	// to take away from them. So the client dials the upstream named in the
	// config and nothing else. Everything else about the default transport,
	// pooling and HTTP/2 included, is kept.
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	direct.MaxIdleConns = 1024
	direct.MaxIdleConnsPerHost = 1024
	direct.MaxConnsPerHost = 0
	direct.DisableCompression = true
	direct.WriteBufferSize = 64 << 10
	direct.ReadBufferSize = 64 << 10
	proxy.ProxyHttpClient = &http.Client{Timeout: cfg.Deadline, Transport: direct}

	// A cloud call gets the same transport for the same reasons, and one thing
	// more: it does not follow a redirect. A dialect talks to an endpoint that
	// answers; a cloud API answers a `Location` too, and following one would let
	// the far end choose the next far end — the decision the nil Proxy above
	// exists to keep. Unfollowed, a 3xx is returned to the caller as what it is.
	s.fetcher = &http.Client{
		Timeout:   cfg.Deadline,
		Transport: direct,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	respHdrTimeout := cfg.ResponseHeaderTimeout
	if respHdrTimeout <= 0 {
		respHdrTimeout = DefaultResponseHeaderTimeout
	}
	if cfg.Deadline > 0 && respHdrTimeout > cfg.Deadline {
		respHdrTimeout = cfg.Deadline
	}

	// Streaming AI relay uses ResponseHeaderTimeout rather than a whole-body
	// client Timeout so dead upstreams release slots promptly without truncating
	// long SSE streams once response headers arrive.
	streamTr := direct.Clone()
	streamTr.ResponseHeaderTimeout = respHdrTimeout
	s.relayer = &http.Client{
		Transport:     streamTr,
		CheckRedirect: blockRedirects,
	}

	// Declarative policy proxy client: Proxy is nil (ignores HTTP_PROXY env),
	// TLS certificates are verified, and CheckRedirect ALWAYS blocks redirects.
	proxyTr := direct.Clone()
	proxyTr.ResponseHeaderTimeout = respHdrTimeout
	s.proxyClient = &http.Client{
		Transport:     proxyTr,
		CheckRedirect: blockRedirects,
	}

	// 16 KiB header read buffer accommodates FIPS 204 ML-DSA-65 bearer JWTs (~4.8 KiB).
	s.app = zip.New(zip.Config{AppName: "egress", ReadBufferSize: 16 * 1024})

	// The gate is the FIRST thing registered, and it is registered on the app
	// rather than wrapped around each route. That is not a style choice, it is
	// the only placement that holds.
	//
	// A typed op is not reachable only at the path it was declared at. The
	// framework also projects it onto an op-call plane, an MCP tool and an
	// OpenAPI document, and it installs those routes itself, at serve time.
	// Middleware wrapped around a handler at registration covers the declared
	// path and nothing else — measured, not assumed: a ZAP call to the op plane
	// carrying no token reached a per-route-gated op and was answered. Ahead of
	// every route, the gate covers the projections too, because they are routes
	// like any other and they are added after it.
	// Operational liveness/readiness probes (unauthenticated, zero state/secrets)
	// live strictly on raw GET /healthz and GET /readyz before the auth gate.
	// Every /v1/* route and typed-op projection is registered AFTER s.gate.
	s.app.Use(middleware.Recover(), middleware.RequestID())
	s.app.Raw(http.MethodGet, "/healthz", s.healthz)
	s.app.Raw(http.MethodGet, "/readyz", s.healthz)
	s.app.Use(zip.Handler(s.gate), zip.Handler(s.limit))

	s.app.Raw("POST", "/v1/call", s.call)
	s.app.Raw("POST", "/v1/relay", s.relay)
	s.app.Raw(zip.MethodAll, "/v1/route/:route/*", s.route)
	s.app.Raw(zip.MethodAll, "/v1/route/:route", s.route)
	s.app.Post("/v1/enroll", s.enroll,
		zip.WithOperationID("egress_enroll"),
		zip.WithSummary("Seal a customer's own provider key. It is never readable again."))
	s.app.Post("/v1/fetch", s.fetch,
		zip.WithOperationID("egress_fetch"),
		zip.WithSummary("Make one cloud API call. The credential stays here."))
	s.app.Get("/v1/health", s.health,
		zip.WithOperationID("egress_health"),
		zip.WithSummary("Report whether this replica is serving"))
	return s, nil
}

// Listen serves until shutdown.
//
// A protocol listener is bound BEFORE the ZAP one, and a bind that fails ends
// the process. A replica that came up answering calls while every database
// caller found nothing behind the address it was given is worse than one that
// did not come up: the first looks healthy.
func (s *Server) Listen() error {
	open, err := s.serve()
	if err != nil {
		return err
	}
	defer shut(open, s.log)
	stopReload := s.WatchPolicyReload()
	defer stopReload()
	addrs, cleanup := s.listenAddrs()
	defer cleanup()
	return s.app.Listen(addrs...)
}

func (s *Server) listenAddrs() ([]string, func()) {
	var addrs []string
	var cleanups []func()
	if s.tlsCfg != nil {
		addrs = append(addrs, registerPQTLSAddr(schemeZAPPQTLS, s.cfg.Listen, s.tlsCfg, &cleanups))
		if s.cfg.HTTPListen != "" {
			if strings.HasPrefix(s.cfg.HTTPListen, "http://") {
				// Explicit http:// keeps operational /healthz probes and
				// transitional in-cluster HTTP callers working with zero
				// downtime while ZAP :9653 enforces Pure-PQ mTLS 1.3.
				addrs = append(addrs, s.cfg.HTTPListen)
			} else {
				httpAddr := strings.TrimPrefix(s.cfg.HTTPListen, "https://")
				addrs = append(addrs, registerPQTLSAddr(schemeHTTPSPQTLS, httpAddr, s.tlsCfg, &cleanups))
			}
		}
	} else {
		addrs = append(addrs, s.cfg.Listen)
		if s.cfg.HTTPListen != "" {
			httpAddr := s.cfg.HTTPListen
			if !strings.Contains(httpAddr, "://") {
				httpAddr = "http://" + httpAddr
			}
			addrs = append(addrs, httpAddr)
		}
	}
	return addrs, func() {
		for _, fn := range cleanups {
			fn()
		}
	}
}

// App exposes the router so a test can drive it without a socket.
func (s *Server) App() *zip.App { return s.app }

// Close wipes the in-memory sealed secret cache, clears the verified-token
// cache, and closes any open audit log.
func (s *Server) Close() error {
	s.verify.Close()
	s.secretCache.Purge()
	s.pqZAPClient.CloseIdleConnections()
	return s.audit.Close()
}

// SetAuditWriter directs append-only JSONL audit records to w.
func (s *Server) SetAuditWriter(w io.Writer) {
	s.audit.SetWriter(w)
}

// SetPolicy validates and atomically installs a declarative PolicySet on s.
// If validation fails, the previous active policy stays intact (fail-closed).
func (s *Server) SetPolicy(ps *PolicySet) error {
	compiled, err := CompilePolicy(ps, s.secretCache)
	if err != nil {
		return err
	}
	s.policy.Store(compiled)
	return nil
}

// ReloadPolicyFile loads, parses, and fully validates a declarative policy file
// before atomically swapping it into s. If any step fails, the previous active
// policy remains untouched (fail-closed).
func (s *Server) ReloadPolicyFile(filePath string) error {
	if strings.TrimSpace(filePath) == "" {
		return errors.New("egress: policy file path is empty")
	}
	ps, err := LoadPolicyFile(filePath)
	if err != nil {
		return err
	}
	return s.SetPolicy(ps)
}

// ReloadPolicy atomically reloads s.cfg.PolicyFile if configured.
func (s *Server) ReloadPolicy() error {
	return s.ReloadPolicyFile(s.cfg.PolicyFile)
}

// RouteCount returns the number of compiled declarative policy routes.
func (s *Server) RouteCount() int {
	cp := s.policy.Load()
	if cp == nil {
		return 0
	}
	return len(cp.routes)
}

// healthz answers unauthenticated operational liveness/readiness probes with
// zero state, version, configuration, or secret details. Raw unnormalized path
// verification prevents traversal tricks like /v1/route/foo/../../healthz from
// reaching this handler.
func (s *Server) healthz(c *zip.Ctx) error {
	rawOrig := rawRequestPath(c)
	if rawOrig != "/healthz" && rawOrig != "/readyz" {
		return zip.ErrUnauthorized("not identified")
	}
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

// gate is the only entry point. A caller that cannot be identified is refused before
// anything reads a credential, because an unidentifiable caller has no tenant
// to spend from and nobody to bill.
func (s *Server) gate(c *zip.Ctx) error {
	run := c.Header("X-Hanzo-Run-Id")
	if run == "" {
		run = c.Header("X-Request-ID")
	}
	origPath := rawRequestPath(c)
	p, wc, err := s.verify.VerifyIdentity(c.Context(), c.Header("Authorization"))
	if err != nil {
		if strings.HasPrefix(origPath, "/v1/route/") {
			s.emitAudit(AuditRecord{
				CallerSub: "anonymous",
				Principal: "anonymous",
				RouteID:   routeIDFromPath(origPath),
				Method:    strings.ToUpper(strings.TrimSpace(c.Method())),
				Path:      origPath,
				Status:    http.StatusUnauthorized,
				Decision:  "deny",
				Reason:    "not identified",
				RunID:     clip(run),
			}, bearer(c.Header("Authorization")))
		} else {
			s.log.Warn("refused",
				"decision", "deny", "destination", c.Path(),
				"run", clip(run), "principal", "anonymous", "error", "not identified")
		}
		return zip.ErrUnauthorized("not identified")
	}
	// Reject raw path traversal on /v1/route/ BEFORE Fiber normalizes `..`
	// segments (which could otherwise route /v1/route/foo/../../v1/health
	// outside the route handler).
	if strings.HasPrefix(origPath, "/v1/route/") && hasRawTraversal(origPath) {
		sub := wc.Subject
		if sub == "" {
			sub = p.redacted()
		}
		s.emitAudit(AuditRecord{
			CallerSub:      sub,
			ServiceAccount: wc.ServiceAccount,
			RepositoryID:   wc.RepositoryID,
			Actor:          wc.Actor(),
			Org:            p.Org,
			Principal:      p.redacted(),
			JTI:            wc.JTI,
			RouteID:        routeIDFromPath(origPath),
			Method:         strings.ToUpper(strings.TrimSpace(c.Method())),
			Path:           origPath,
			Status:         http.StatusForbidden,
			Decision:       "deny",
			Reason:         ErrPathDenied.Error(),
			RunID:          clip(run),
		}, bearer(c.Header("Authorization")))
		return zip.Errorf(http.StatusForbidden, "%s", ErrPathDenied.Error())
	}
	c.SetContext(withWorkload(withRun(with(c.Context(), p), run), wc))
	return c.Next()
}

func routeIDFromPath(raw string) string {
	rest, ok := strings.CutPrefix(raw, "/v1/route/")
	if !ok {
		return ""
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return clip(rest)
}

// limit caps how fast one principal may spend. It is keyed on the verified
// principal, never on a header: a ceiling keyed on something the caller writes
// is a ceiling the caller sets.
func (s *Server) limit(c *zip.Ctx) error {
	p, ok := principalOf(c.Context())
	if !ok {
		return zip.ErrUnauthorized("not identified")
	}
	if !s.limiter.admit(p.who()) {
		s.log.Warn("refused",
			"decision", "deny", "org", p.Org, "kind", p.Kind,
			"principal", p.redacted(), "run", runOf(c.Context()),
			"destination", c.Path(), "error", "too many calls")
		return zip.Errorf(http.StatusTooManyRequests, "too many calls")
	}
	return c.Next()
}

// call makes one upstream request and streams the answer back as it arrives.
//
// It is the one route here that is not a typed op, and deliberately: a typed op
// is one input to one output, and a token stream has no single output to
// describe. The answer's frames are the provider's own; egress appends one
// final frame of its own, the meter, which is the record of what was spent.
func (s *Server) call(c *zip.Ctx) error {
	p, ok := principalOf(c.Context())
	if !ok {
		return zip.ErrUnauthorized("not identified")
	}
	var in Call
	if err := json.Unmarshal(c.Body(), &in); err != nil {
		s.log.Warn("refused",
			"decision", "deny", "org", p.Org, "kind", p.Kind,
			"principal", p.redacted(), "run", runOf(c.Context()),
			"destination", "/v1/call", "error", "body is not a call")
		return zip.ErrBadRequest("body is not a call")
	}

	c.SetHeader("Content-Type", "text/event-stream")
	c.SetHeader("Cache-Control", "no-cache")

	// Everything the stream needs is captured here, by value. The callback runs
	// after this handler returns, so it must not reach back into the request.
	runID := runOf(c.Context())
	dest := s.callDestination(in.Provider)
	return c.SendStreamWriter(func(w *bufio.Writer) {
		out := &frames{to: w}
		meter, err := s.spend(withRun(context.Background(), runID), p, &in, out)
		if err != nil {
			s.log.Warn("refused",
				"decision", "deny", "destination", dest, "run", runID,
				"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
				"provider", in.Provider, "model", in.Model, "error", err.Error())
			out.emit("error", map[string]string{"error": err.Error()})
			return
		}
		s.log.Info("spend",
			"decision", "allow", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
			"provider", meter.Provider, "model", meter.Model, "scope", meter.Scope,
			"prompt", meter.Prompt, "completion", meter.Completion, "total", meter.Total,
			"price", meter.Price, "currency", meter.Currency, "millis", meter.Millis)
		out.emit("meter", meter)
	})
}

// Enroll seals a customer's own provider key.
type Enroll struct {
	// Provider is the vendor the key belongs to, spelled as hanzoai/ai spells
	// it.
	Provider string `json:"provider" url:"-" validate:"required"`
	// Label distinguishes several keys for one vendor. Empty means "default".
	Label string `json:"label" url:"-"`
	// Key is the credential. It is sealed and never read back — not by its
	// owner, not by an operator, not by a support tool.
	Key string `json:"key" url:"-" validate:"required"`
}

// Enrolled says where a key went, and nothing about the key.
type Enrolled struct {
	Provider string `json:"provider"`
	Label    string `json:"label"`
	Scope    string `json:"scope"`
}

// enroll seals a key at the path the verified principal owns. The path is built
// from the token, so a caller cannot enrol into somebody else's custody, and
// there is no route that reads one back out.
func (s *Server) enroll(ctx context.Context, in *Enroll) (*Enrolled, error) {
	p, ok := principalOf(ctx)
	if !ok {
		return nil, zip.ErrUnauthorized("not identified")
	}
	runID := runOf(ctx)
	provider, ok := slug(in.Provider)
	if !ok {
		s.log.Warn("refused",
			"decision", "deny", "destination", "kms:enroll", "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind, "error", "unknown provider")
		return nil, zip.ErrBadRequest("unknown provider")
	}
	label := in.Label
	if label == "" {
		label = "default"
	}
	if !segment(label) {
		s.log.Warn("refused",
			"decision", "deny", "destination", "kms:"+provider, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind, "error", "label is not a name")
		return nil, zip.ErrBadRequest("label is not a name")
	}
	dest := "kms:" + provider + "/" + label
	if in.Key == "" {
		s.log.Warn("refused",
			"decision", "deny", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind, "error", "key is empty")
		return nil, zip.ErrBadRequest("key is empty")
	}
	if err := s.custody.enroll(ctx, p, provider, label, in.Key); err != nil {
		s.log.Warn("enroll failed",
			"decision", "deny", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind, "provider", provider)
		return nil, zip.ErrInternal("could not seal the key")
	}
	s.log.Info("enrolled",
		"decision", "allow", "destination", dest, "run", runID,
		"org", p.Org, "principal", p.redacted(), "kind", p.Kind, "provider", provider, "label", label)
	return &Enrolled{Provider: in.Provider, Label: label, Scope: ScopeUser}, nil
}

// Nothing is an operation that reads no part of its request.
type Nothing struct{}

// Ready is what health answers. It carries no state — not a version, not a
// configuration, not a count. Diagnosis happens from the metrics and logs that
// leave this host, never by asking the host about itself.
type Ready struct {
	Ready bool `json:"ready"`
}

// health answers only an identified caller. Every handler here re-checks the
// principal rather than trusting that something upstream did: the gate is the
// perimeter, this is what makes a handler reached by some other road refuse on
// its own account.
func (s *Server) health(ctx context.Context, _ *Nothing) (*Ready, error) {
	if _, ok := principalOf(ctx); !ok {
		return nil, zip.ErrUnauthorized("not identified")
	}
	return &Ready{Ready: true}, nil
}

// limiter caps calls per principal over a fixed window, sharded across 64
// buckets to avoid global mutex serialization at high concurrency.
const shardCount = 64

type limiterShard struct {
	mu   sync.Mutex
	seen map[string]*window
}

type limiter struct {
	rpm    int
	shards [shardCount]limiterShard
}

type window struct {
	n     int
	until int64 // unix nanos
}

func newLimiter(rpm int) *limiter {
	l := &limiter{rpm: rpm}
	for i := range l.shards {
		l.shards[i].seen = make(map[string]*window, 16)
	}
	return l
}

func shardIndex(key string) uint64 {
	// FNV-1a 64-bit inline over string bytes (zero allocations).
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= prime64
	}
	return h & (shardCount - 1)
}

// admit reports whether one more call is within the ceiling.
func (l *limiter) admit(key string) bool {
	now := time.Now().UnixNano()
	sh := &l.shards[shardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if sh.seen == nil {
		sh.seen = make(map[string]*window, 16)
	}
	w, ok := sh.seen[key]
	if !ok || now > w.until {
		if len(sh.seen) >= 64 {
			for k, ew := range sh.seen {
				if now > ew.until {
					delete(sh.seen, k)
				}
			}
		}
		sh.seen[key] = &window{n: 1, until: now + int64(time.Minute)}
		return true
	}
	if w.n >= l.rpm {
		return false
	}
	w.n++
	return true
}

// flights bounds concurrent in-flight operations across three tiers:
//  1. total replica capacity (lock-free atomic counter)
//  2. per-organization capacity (64-way sharded)
//  3. per-workload/principal capacity (64-way sharded)
type flightShard struct {
	mu     sync.Mutex
	counts map[string]int
}

type flights struct {
	total  int64
	perOrg int
	perWho int

	active    atomic.Int64
	orgShards [shardCount]flightShard
	whoShards [shardCount]flightShard
}

func newFlights(total, perOrg, perWho int) *flights {
	f := &flights{
		total:  int64(total),
		perOrg: perOrg,
		perWho: perWho,
	}
	for i := range f.orgShards {
		f.orgShards[i].counts = make(map[string]int, 8)
		f.whoShards[i].counts = make(map[string]int, 8)
	}
	return f
}

func (f *flights) acquireRaw(org, who string) bool {
	if f == nil {
		return true
	}
	if f.total > 0 {
		for {
			cur := f.active.Load()
			if cur >= f.total {
				return false
			}
			if f.active.CompareAndSwap(cur, cur+1) {
				break
			}
		}
	} else {
		f.active.Add(1)
	}

	orgSh := &f.orgShards[shardIndex(org)]
	orgSh.mu.Lock()
	if f.perOrg > 0 && orgSh.counts[org] >= f.perOrg {
		orgSh.mu.Unlock()
		f.active.Add(-1)
		return false
	}
	orgSh.counts[org]++
	orgSh.mu.Unlock()

	whoSh := &f.whoShards[shardIndex(who)]
	whoSh.mu.Lock()
	if f.perWho > 0 && whoSh.counts[who] >= f.perWho {
		whoSh.mu.Unlock()
		orgSh.mu.Lock()
		if orgSh.counts[org] <= 1 {
			delete(orgSh.counts, org)
		} else {
			orgSh.counts[org]--
		}
		orgSh.mu.Unlock()
		f.active.Add(-1)
		return false
	}
	whoSh.counts[who]++
	whoSh.mu.Unlock()

	return true
}

func (f *flights) releaseRaw(org, who string) {
	if f == nil {
		return
	}
	whoSh := &f.whoShards[shardIndex(who)]
	whoSh.mu.Lock()
	if whoSh.counts[who] <= 1 {
		delete(whoSh.counts, who)
	} else {
		whoSh.counts[who]--
	}
	whoSh.mu.Unlock()

	orgSh := &f.orgShards[shardIndex(org)]
	orgSh.mu.Lock()
	if orgSh.counts[org] <= 1 {
		delete(orgSh.counts, org)
	} else {
		orgSh.counts[org]--
	}
	orgSh.mu.Unlock()

	f.active.Add(-1)
}

// acquire reserves one in-flight slot across all three tiers and returns an
// idempotent release function.
func (f *flights) acquire(p Principal) (func(), bool) {
	if f == nil {
		return func() {}, true
	}
	who := p.who()
	if !f.acquireRaw(p.Org, who) {
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			f.releaseRaw(p.Org, who)
		})
	}, true
}

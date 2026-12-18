// The client is its own module so that adopting egress costs a caller the
// contract and nothing else. Requiring the parent would drag the KMS client,
// the provider dialects and the key library into a process whose whole point is
// that it holds no key — and, measured on visor, an unrelated authz upgrade
// that broke its build.
module github.com/hanzoai/egress/spend

go 1.27.1

require (
	github.com/valyala/fasthttp v1.72.0
	zap-proto.io/http v0.3.13
)

require (
	github.com/andybalholm/brotli v1.2.1 // indirect
	github.com/klauspost/compress v1.18.6 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	zap-proto.io/go v1.9.5 // indirect
)

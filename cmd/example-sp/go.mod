// example-sp is a lab-only SAML service provider (crewjam samlsp) that
// drives conductor-idp in the e2e suite. It is a module of its own so the
// service-provider side of crewjam/saml, which conductor-idp never runs
// (it is an identity provider), stays out of the idp module's build and
// vulnerability gate: see docs/decisions.md D16. It is never packaged.
module github.com/openbasalt/samba-conductor-idp/cmd/example-sp

go 1.27.5

require (
	github.com/beevik/etree v1.8.1
	github.com/crewjam/saml v0.6.5
)

require (
	code.dny.dev/ssrf v0.3.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/russellhaering/goxmldsig v1.6.1 // indirect
	golang.org/x/crypto v0.62.0 // indirect
)

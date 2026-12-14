.PHONY: check package
check:
	go vet .
	go vet -tags production .
	go test .
	go test -tags production .

package:
	@set -eu; for mode in staging production; do \
		mkdir -p dist/$$mode; \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags "$$mode" -buildvcs=false -trimpath -ldflags='-s -w' -o dist/$$mode/main .; \
		zip -q -X -j - dist/$$mode/main > dist/$$mode.zip; \
		unzip -tq dist/$$mode.zip; \
		test "$$(unzip -Z1 dist/$$mode.zip)" = main; \
	done
	sha256sum dist/staging.zip dist/production.zip

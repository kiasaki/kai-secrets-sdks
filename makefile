.PHONY: test test-ci test-race

test: test-ci test-race

test-ci:
	test -z "$$(gofmt -l protocol sdk/go)"
	go vet ./...
	go test ./...
	bundle exec ruby sdk/ruby/test/client_test.rb
	bundle exec ruby sdk/ruby/test/flags_test.rb

# The race detector is too slow for every commit: CI runs it weekly. It needs cgo.
test-race:
	CGO_ENABLED=1 go test -race -count=1 ./...

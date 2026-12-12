.PHONY: test

test:
	test -z "$$(gofmt -l protocol sdk/go)"
	go vet ./...
	go test -race ./...
	bundle exec ruby sdk/ruby/test/client_test.rb
	bundle exec ruby sdk/ruby/test/flags_test.rb

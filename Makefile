.PHONY: b s

b:
	go build -o slow_cooker ./cmd/slow_cooker

s: b
	./slow_cooker serve

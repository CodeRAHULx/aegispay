.PHONY: build run test race bench vet docker-up docker-down k8s-apply

build:
	go build -trimpath -o bin/aegispay ./cmd/gateway

run:
	go run ./cmd/gateway

test:
	go test -v ./...

race:
	go test -race -v ./...

bench:
	go test -bench=. -benchmem ./internal/security ./internal/ratelimit

vet:
	go vet ./...

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

k8s-apply:
	kubectl apply -k deploy/k8s

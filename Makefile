.PHONY: build test test-network clean docker run install

BINARY_NAME=domain-analyzer
DOCKER_IMAGE=domain-analyzer

build:
	go build -o $(BINARY_NAME) .

test:
	go test -v -cover

test-network:
	NETWORK_TESTS=1 go test -v -timeout 60s

clean:
	rm -f $(BINARY_NAME)
	rm -rf ~/.cache/domain-analyzer
	go clean

docker:
	docker build -t $(DOCKER_IMAGE) .

run:
	./$(BINARY_NAME) --domain example.com --verbose

install:
	go install

fmt:
	go fmt ./...

vet:
	go vet ./...

lint:
	golangci-lint run

all: clean build test
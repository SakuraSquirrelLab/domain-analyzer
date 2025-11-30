#!/bin/bash

set -e

echo "=========================================="
echo "Domain Infrastructure Analyzer - Build Script"
echo "=========================================="

print_usage() {
    echo "Usage: $0 [command]"
    echo ""
    echo "Commands:"
    echo "  build       - Build the binary"
    echo "  test        - Run unit tests"
    echo "  test-full   - Run all tests including network tests"
    echo "  docker      - Build Docker image"
    echo "  clean       - Clean build artifacts"
    echo "  install     - Install to GOPATH"
    echo "  all         - Run clean, build, and test"
    echo "  help        - Show this help message"
}

build_binary() {
    echo "Building binary..."
    go build -ldflags="-s -w" -o domain-analyzer .
    echo "✓ Build complete: domain-analyzer"
}

run_tests() {
    echo "Running unit tests..."
    go test -v -cover
    echo "✓ Unit tests passed"
}

run_full_tests() {
    echo "Running all tests (including network tests)..."
    NETWORK_TESTS=1 go test -v -timeout 120s -cover
    echo "✓ All tests passed"
}

build_docker() {
    echo "Building Docker image..."
    docker build -t domain-analyzer:latest .
    echo "✓ Docker image built: domain-analyzer:latest"
}

clean_artifacts() {
    echo "Cleaning artifacts..."
    rm -f domain-analyzer
    rm -f *.json *.dot *.png
    rm -rf coverage.out coverage.html
    go clean
    echo "✓ Clean complete"
}

install_binary() {
    echo "Installing to GOPATH..."
    go install
    echo "✓ Installed to $(go env GOPATH)/bin/domain-analyzer"
}

run_all() {
    clean_artifacts
    build_binary
    run_tests
    echo ""
    echo "=========================================="
    echo "Build complete! Run with:"
    echo "  ./domain-analyzer --domain example.com"
    echo "=========================================="
}

case "${1:-all}" in
    build)
        build_binary
        ;;
    test)
        run_tests
        ;;
    test-full)
        run_full_tests
        ;;
    docker)
        build_docker
        ;;
    clean)
        clean_artifacts
        ;;
    install)
        install_binary
        ;;
    all)
        run_all
        ;;
    help)
        print_usage
        ;;
    *)
        echo "Unknown command: $1"
        echo ""
        print_usage
        exit 1
        ;;
esac
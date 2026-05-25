BINARY := dnstroubleshooter
BIN_DIR := bin

.PHONY: build test lint install clean

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags="-s -w" -o $(BIN_DIR)/$(BINARY) .

test:
	go test ./...

lint:
	golangci-lint run

install:
	go install .

clean:
	rm -rf $(BIN_DIR)

# Quick smoke test
.PHONY: smoke
smoke: build
	@echo "--- random (10 queries to 8.8.8.8) ---"
	./$(BIN_DIR)/$(BINARY) random --count 10 --resolver 8.8.8.8:53
	@echo ""
	@echo "--- analyze google.com ---"
	./$(BIN_DIR)/$(BINARY) analyze google.com --skip-smtp
	@echo ""
	@echo "--- compare google.com ---"
	./$(BIN_DIR)/$(BINARY) compare google.com

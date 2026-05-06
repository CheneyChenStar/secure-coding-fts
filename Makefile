CC       = gcc
CFLAGS   = -std=gnu99 -Wall -Wextra -Werror \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
           -fPIE -Wformat=2 -Wformat-security
# macOS doesn't support -z relro/now (ELF-only)
ifeq ($(shell uname -s),Linux)
  LDFLAGS  = -Wl,-z,relro -Wl,-z,now
else
  LDFLAGS  =
endif

INC_DIR  = include
SRC_DIR  = src
VULN_DIR = vulnerable
FIXED_DIR= fixed
TEST_DIR = tests
BUILD_DIR= build

# Source modules (common names, not full paths)
SRC_FILES = main server protocol auth file_handler command_parser utils logger

# Object file lists
SAFE_OBJS  = $(addprefix $(BUILD_DIR)/, $(addsuffix .o, $(SRC_FILES)))

# Modules that differ between versions
SWAP_MODS  = auth protocol file_handler command_parser
KEPT_MODS  = $(filter-out $(SWAP_MODS), $(SRC_FILES))
KEPT_OBJS  = $(addprefix $(BUILD_DIR)/, $(addsuffix .o, $(KEPT_MODS)))
VULN_OBJS  = $(addprefix $(BUILD_DIR)/v_, $(addsuffix .o, $(SWAP_MODS)))
FIXED_OBJS = $(addprefix $(BUILD_DIR)/f_, $(addsuffix .o, $(SWAP_MODS)))

.PHONY: all build vulnerable fixed test fuzz scan clean help

all: build

help:
	@echo "FTS — File Transfer Server (Secure Coding Training)"
	@echo ""
	@echo "Targets:"
	@echo "  make build       Build safe version (CI scan target)"
	@echo "  make vulnerable   Build vulnerable version (training target)"
	@echo "  make fixed        Build fixed version (answer key)"
	@echo "  make fuzz         Build with ASAN+UBSAN"
	@echo "  make test         Run test suite"
	@echo "  make scan         Run local CodeQL scan"
	@echo "  make clean        Remove build artifacts"

# ──── Safe version ────

build: $(BUILD_DIR)/fts_server

$(BUILD_DIR)/fts_server: $(SAFE_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -c $< -o $@

# ──── Vulnerable version (training) ────

vulnerable: $(BUILD_DIR)/fts_server_vuln

$(BUILD_DIR)/fts_server_vuln: $(KEPT_OBJS) $(VULN_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

# Vulnerable code is deliberately insecure — relax warnings that flag intentional vulns
VULN_CFLAGS = $(CFLAGS) -Wno-format-security -Wno-unused-parameter -Wno-unused-variable

$(BUILD_DIR)/v_%.o: $(VULN_DIR)/v_%.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(VULN_CFLAGS) -I$(INC_DIR) -DINCLUDE_VULNERABLE -c $< -o $@

# ──── Fixed version (answer key) ────

fixed: $(BUILD_DIR)/fts_server_fixed

$(BUILD_DIR)/fts_server_fixed: $(KEPT_OBJS) $(FIXED_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/f_%.o: $(FIXED_DIR)/f_%.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -c $< -o $@

# ──── Fuzz build ────

fuzz: CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
fuzz: LDFLAGS += -fsanitize=address,undefined
fuzz: build

# ──── Tests ────

test: build
	@chmod +x $(TEST_DIR)/run_all.sh
	@$(TEST_DIR)/run_all.sh

# ──── CodeQL Scan ────

scan:
	@command -v codeql >/dev/null 2>&1 || { echo "Error: codeql CLI not found."; exit 1; }
	codeql database create $(BUILD_DIR)/codeql-db --language=cpp --command="$(MAKE) build"
	codeql database analyze $(BUILD_DIR)/codeql-db --format=sarif-latest \
		--output=$(BUILD_DIR)/scan-results.sarif \
		--download security-extended security-and-quality
	@echo "Scan results: $(BUILD_DIR)/scan-results.sarif"

# ──── Clean ────

clean:
	rm -rf $(BUILD_DIR)/*

CC ?= cc
CFLAGS ?= -O2 -g
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?=
OPENSSL_DIR ?=
OPENSSL_LIBDIR ?= $(OPENSSL_DIR)/lib
ifeq ($(strip $(OPENSSL_DIR)),)
OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs libcrypto 2>/dev/null)
else
OPENSSL_CFLAGS := -I$(OPENSSL_DIR)/include
OPENSSL_LIBS := -L$(OPENSSL_LIBDIR) -Wl,-rpath,$(OPENSSL_LIBDIR) -lcrypto
endif
COMMON_CFLAGS := -std=c11 -Wall -Wextra -Wpedantic
BUILD_DIR := build
PROGRAMS := $(BUILD_DIR)/sm4_correctness_test $(BUILD_DIR)/sm4_perf
.PHONY: all clean test perf
all: $(PROGRAMS)
$(BUILD_DIR):
	mkdir -p $@
$(BUILD_DIR)/%.o: %.c sm4_test_common.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) $(COMMON_CFLAGS) -c $< -o $@
$(BUILD_DIR)/sm4_correctness_test: $(BUILD_DIR)/sm4_correctness_test.o $(BUILD_DIR)/sm4_vector_test.o $(BUILD_DIR)/sm4_encrypt_decrypt_test.o $(BUILD_DIR)/sm4_xts_test.o $(BUILD_DIR)/sm4_gcm_test.o $(BUILD_DIR)/sm4_test_common.o
	$(CC) $(LDFLAGS) $^ $(OPENSSL_LIBS) $(LDLIBS) -o $@
$(BUILD_DIR)/sm4_perf: $(BUILD_DIR)/sm4_perf.o $(BUILD_DIR)/sm4_test_common.o
	$(CC) $(LDFLAGS) $^ $(OPENSSL_LIBS) $(LDLIBS) -o $@
TEST_TARGET := $(BUILD_DIR)/sm4_correctness_test
test: $(TEST_TARGET)
	$(TEST_TARGET)
perf: $(BUILD_DIR)/sm4_perf
	$(BUILD_DIR)/sm4_perf

clean:
	rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/sm4_*_test $(BUILD_DIR)/sm4_perf

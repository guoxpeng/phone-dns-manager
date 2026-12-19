CXX ?= c++
CPPFLAGS += -Iinclude
CXXFLAGS += -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -pthread
SOURCES := src/core.cpp src/transaction.cpp src/vpn_link.cpp src/netlink.cpp src/coordinator.cpp src/lease_store.cpp
HEADERS := $(wildcard include/pdm/*.hpp)
.PHONY: test clean sanitize
build/pdm_core_tests: $(SOURCES) $(HEADERS) tests/core_tests.cpp
	mkdir -p build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SOURCES) tests/core_tests.cpp -o $@
test: build/pdm_core_tests
	./build/pdm_core_tests
sanitize:
	mkdir -p build
	$(CXX) $(CPPFLAGS) -std=c++17 -O1 -g -Wall -Wextra -Wpedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer $(SOURCES) tests/core_tests.cpp -o build/pdm_sanitize
	ASAN_OPTIONS=$${ASAN_OPTIONS:-detect_leaks=1} ./build/pdm_sanitize
clean:
	rm -rf build

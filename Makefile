REQUIRED_TOOLS := clang bpftool
REQUIRED_PKGS := libcurl-devel libbpf-devel zlib-devel nlohmann-json-devel bpftool clang llvm ncurses-devel

SRC_DIR := src
OUTPUT_DIR ?= output
.DEFAULT_GOAL := all

ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
    TARGET_ARCH := x86
else ifeq ($(ARCH),aarch64)
    TARGET_ARCH := arm64
endif

TARGETS := $(patsubst $(SRC_DIR)/%.c,$(OUTPUT_DIR)/%.o,$(wildcard $(SRC_DIR)/*.c))
CXX_OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(OUTPUT_DIR)/%.o,$(wildcard $(SRC_DIR)/*.cpp))
DEPFILES := $(TARGETS:.o=.d) $(CXX_OBJS:.o=.d)

BPF_CFLAGS = -Wno-unknown-attributes
BPF_CFLAGS += -Wno-deprecated-declarations
BPF_CFLAGS += -g0 -fno-asynchronous-unwind-tables
BPF_CFLAGS += -ferror-limit=5

PROJ_CXXFLAGS := -std=c++17 -Wall -Wextra -Wunused -Werror
PROJ_CXXFLAGS += -Wno-deprecated-declarations
PROJ_CXXFLAGS += -g0 -fno-asynchronous-unwind-tables
PROJ_CXXFLAGS += -ferror-limit=5
# Match ABI-affecting compile definitions of a shared libcpp-httplib.so (e.g.
# CPPHTTPLIB_OPENSSL_SUPPORT changes httplib::Response/Client/Server layout).
HTTPLIB_CMAKE := $(firstword $(wildcard /usr/lib64/cmake/httplib/httplibTargets.cmake /usr/lib/cmake/httplib/httplibTargets.cmake /usr/local/lib64/cmake/httplib/httplibTargets.cmake))
ifneq ($(HTTPLIB_CMAKE),)
    HTTPLIB_ABI_DEFS := $(shell \
        defs=""; \
        if grep -qE 'BOOL:(TRUE|ON)>:CPPHTTPLIB_OPENSSL_SUPPORT' "$(HTTPLIB_CMAKE)" && [ -f /usr/include/openssl/ssl.h ]; then defs="$$defs -DCPPHTTPLIB_OPENSSL_SUPPORT"; fi; \
        if grep -qE 'BOOL:(TRUE|ON)>:CPPHTTPLIB_ZLIB_SUPPORT' "$(HTTPLIB_CMAKE)" && [ -f /usr/include/zlib.h ]; then defs="$$defs -DCPPHTTPLIB_ZLIB_SUPPORT"; fi; \
        if grep -qE 'BOOL:(TRUE|ON)>:CPPHTTPLIB_BROTLI_SUPPORT' "$(HTTPLIB_CMAKE)" && [ -f /usr/include/brotli/decode.h ]; then defs="$$defs -DCPPHTTPLIB_BROTLI_SUPPORT"; fi; \
        if grep -qE 'BOOL:(TRUE|ON)>:CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO' "$(HTTPLIB_CMAKE)"; then defs="$$defs -DCPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO"; fi; \
        echo "$$defs")
    PROJ_CXXFLAGS += $(HTTPLIB_ABI_DEFS)
endif
ifeq ($(DEBUG),1)
    PROJ_CXXFLAGS += -DGALA_DEBUG
    BPF_CFLAGS += -DGALA_DEBUG
endif


# Linker flags: prefer /usr/local/lib64 if present (where prometheus-cpp is installed)
LDFLAGS = -lelf -lcurl -lbpf -lcpp-httplib -lprometheus-cpp-core -lprometheus-cpp-pull
# Search path (link time) for libs installed under /usr/local/lib64
EXTRA_LIBDIRS := $(shell [ -d /usr/local/lib64 ] && echo -L/usr/local/lib64 || echo )
# Runtime search path (rpath): /usr/local/lib64 is NOT in the default ld.so
# cache on openEuler, so embed it as rpath so the linked binary can find the
# .so at runtime without requiring LD_LIBRARY_PATH or ldconfig changes.
EXTRA_RPATH := $(shell [ -d /usr/local/lib64 ] && echo -Wl,-rpath,/usr/local/lib64 || echo )
LDFLAGS += $(EXTRA_LIBDIRS) $(EXTRA_RPATH)

CINCLUDE = -I./$(SRC_DIR)/include
CINCLUDE += -I./$(SRC_DIR)/
CINCLUDE += -I./
CINCLUDE += -I/usr/local/include/
#CINCLUDE += -I/usr/src/kernels/$(shell uname -r)

CLANG ?= clang
CLANGXX ?= clang++
CLANG_TIDY ?= clang-tidy
LLC ?= llc

UNAME_S := $(shell uname -s)
ASAN_DIR := $(OUTPUT_DIR)/asan
DEADCODE_DIR := $(OUTPUT_DIR)/deadcode
ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -g
ASAN_ENV := UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
DEADCODE_CXXFLAGS := -ffunction-sections -fdata-sections
LINT_SRCS := $(sort $(wildcard $(SRC_DIR)/*.cpp))

BPF_OBJ := $(OUTPUT_DIR)/filetrace.bpf.o


all: filetrace filetrace-tui

.PHONY: all help clean install deps test test-unit test-e2e test-asan-unit test-asan lint check-deadcode check-slow
.DELETE_ON_ERROR:

help:
	@echo "Build targets:"
	@echo "  all              Build filetrace and filetrace-tui (Linux, requires BTF/bpftool)"
	@echo "  clean            Remove build outputs, generated BPF headers, and test binaries"
	@echo "  install          Install binaries, config, and systemd unit (supports DESTDIR=...)"
	@echo "  deps             Install required build tools and packages via yum"
	@echo "  rpm              Build RPM package via config/gala-filetrace.spec"
	@echo ""
	@echo "Test & check targets:"
	@echo "  test-unit        Fast user-space unit tests: logger, stats, prefilter (no BTF/eBPF, macOS/Linux)"
	@echo "  test-asan-unit   ASan/UBSan user-space unit tests: logger, stats, prefilter (no BTF/eBPF, output/asan/)"
	@echo "  test             Full unit test suite: 8 binaries incl. test_filetrace (compiles BPF, no kernel load)"
	@echo "  test-asan        Full ASan/UBSan unit test suite in output/asan/ (compiles BPF, no kernel load)"
	@echo "  test-e2e         Real eBPF E2E smoke test via tests/smoke_e2e.sh (Linux, requires root)"
	@echo "  lint             Run clang-tidy on src/*.cpp and src/include/ (requires clang-tidy + BPF skel)"
	@echo "  check-deadcode   Detect unused project symbols via GNU ld --gc-sections (Linux, output/deadcode/)"
	@echo "  check-slow       Run test, test-asan, lint, check-deadcode, and test-e2e (if root; REQUIRE_E2E=1 to enforce)"

clean:
	@echo "Cleaning up ..."
	@rm -rf $(OUTPUT_DIR) filetrace filetrace-tui filetrace.o filetrace.skel.h vmlinux.h
	@rm -f tests/test_postdata tests/test_filetrace tests/test_logger tests/test_exporter tests/test_stats tests/test_tui tests/test_tui_main tests/test_prefilter
 
vmlinux.h:
	@echo "Generating kernel type header ..."
	@bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp && mv $@.tmp $@

$(TARGETS): $(OUTPUT_DIR)/%.o: $(SRC_DIR)/%.c vmlinux.h | $(OUTPUT_DIR)
	@echo "Compiling $< to $@ ..."
	@$(CLANG) -target bpf -D__TARGET_ARCH_$(TARGET_ARCH) $(BPF_CFLAGS) $(CINCLUDE) -MMD -MP -g -O2 -c $< -o $@

# create skeleton include file
filetrace.skel.h: $(BPF_OBJ)
	@echo "Generating skeleton header file for BPF object ..."
	@bpftool gen skeleton $< > $@.tmp && mv $@.tmp $@

# Only filetrace.cpp includes the generated eBPF skeleton.
$(OUTPUT_DIR)/filetrace.o: filetrace.skel.h

$(CXX_OBJS): $(OUTPUT_DIR)/%.o: $(SRC_DIR)/%.cpp | $(OUTPUT_DIR)
	@echo "Compiling $< to $@ ..."
	@$(CLANGXX) -c $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -MMD -MP -o $@ $<

# the standalone tui_main.o / tui_runtime.o belong to filetrace-tui and must
# not be linked into the daemon; tui.o stays because -t mode embeds the TUI
filetrace: $(filter-out $(OUTPUT_DIR)/tui_main.o $(OUTPUT_DIR)/tui_runtime.o,$(CXX_OBJS))
	@echo "Linking filetrace ..."
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o $@ $^ $(LDFLAGS) $(TUILDFLAGS)

TUILDFLAGS = -lncurses -ltinfo -lpthread

filetrace-tui: $(OUTPUT_DIR)/tui_main.o $(OUTPUT_DIR)/tui_runtime.o $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/logger.o
	@echo "Linking filetrace-tui ..."
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o $@ $(OUTPUT_DIR)/tui_main.o $(OUTPUT_DIR)/tui_runtime.o $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/logger.o $(LDFLAGS) $(TUILDFLAGS)

$(OUTPUT_DIR) $(ASAN_DIR) $(DEADCODE_DIR):
	@mkdir -p $@

-include $(DEPFILES)

install:
	@install -d $(DESTDIR)/usr/bin
	@install -m 755 filetrace $(DESTDIR)/usr/bin/filetrace
	@install -m 755 filetrace-tui $(DESTDIR)/usr/bin/filetrace-tui
	@install -d $(DESTDIR)/etc/gala-filetrace
	@install -m 644 config/gala-filetrace.json $(DESTDIR)/etc/gala-filetrace/gala-filetrace.json
	@install -d $(DESTDIR)/usr/lib/systemd/system
	@install -m 644 config/gala-filetrace.service $(DESTDIR)/usr/lib/systemd/system/gala-filetrace.service

deps:
	@for tool in $(REQUIRED_TOOLS); do \
		if ! command -v $$tool >/dev/null 2>&1; then \
			echo "Missing tool: $$tool. Installing..."; \
			if ! sudo yum install -y $$tool; then \
				echo "ERROR: failed to install tool $$tool" >&2; \
				exit 1; \
			fi; \
		else \
			echo "Found tool: $$tool"; \
		fi \
	done
	@for pkg in $(REQUIRED_PKGS); do \
		if ! rpm -q $$pkg >/dev/null 2>&1; then \
			echo "Missing package: $$pkg. Installing..."; \
			if ! sudo yum install -y $$pkg; then \
				echo "ERROR: failed to install package $$pkg" >&2; \
				exit 1; \
			fi; \
		else \
			echo "Found package: $$pkg"; \
		fi \
	done
	@if ! test -s /usr/include/httplib.h && \
	   ! test -s /usr/local/include/httplib.h; then \
		echo "Missing httplib.h, installing cpp-httplib-devel..."; \
		sudo yum install -y cpp-httplib-devel || sudo yum install -y cpp-httplib || exit 1; \
		if ! test -s /usr/include/httplib.h && \
		   ! test -s /usr/local/include/httplib.h; then \
			echo "ERROR: httplib.h still missing after install" >&2; \
			exit 1; \
		fi; \
	else \
		echo "Found httplib.h"; \
	fi

RPMBUILD_DIR ?= $(HOME)/rpmbuild
SPEC_FILE := config/gala-filetrace.spec
SOURCE_URL := https://raw.atomgit.com/openeuler/gala-filetrace/archive/refs/heads/master.zip

# Build the RPM package via the spec file in config/.
# The source archive (master.zip) is fetched into $(RPMBUILD_DIR)/SOURCES
# when missing, then handed to rpmbuild. Resulting packages land in
# $(RPMBUILD_DIR)/RPMS/<arch>/.
.PHONY: rpm
rpm:
	@echo "Preparing rpmbuild tree in $(RPMBUILD_DIR) ..."
	@mkdir -p $(RPMBUILD_DIR)/SOURCES
	@if [ ! -s $(RPMBUILD_DIR)/SOURCES/master.zip ]; then \
		echo "Fetching source archive from $(SOURCE_URL) ..."; \
		wget -O $(RPMBUILD_DIR)/SOURCES/master.zip.part $(SOURCE_URL) && \
		mv $(RPMBUILD_DIR)/SOURCES/master.zip.part $(RPMBUILD_DIR)/SOURCES/master.zip; \
	else \
		echo "Using existing source archive $(RPMBUILD_DIR)/SOURCES/master.zip"; \
	fi
	@echo "Running rpmbuild -ba $(SPEC_FILE) ..."
	@rpmbuild -ba --define "_topdir $(RPMBUILD_DIR)" $(SPEC_FILE)
	@echo ""
	@echo "RPM package(s) created in $(RPMBUILD_DIR)/RPMS/ :"
	@ls -lh $(RPMBUILD_DIR)/RPMS/

test-unit: $(OUTPUT_DIR)/logger.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/prefilter.o
	@echo "Building and running Logger unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_logger tests/test_logger.cpp $(OUTPUT_DIR)/logger.o -pthread
	@./tests/test_logger

	@echo "Building and running TraceStats unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_stats tests/test_stats.cpp $(OUTPUT_DIR)/stats.o -pthread
	@./tests/test_stats

	@echo "Building and running KernelPrefilter unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_prefilter tests/test_prefilter.cpp $(OUTPUT_DIR)/prefilter.o -pthread
	@./tests/test_prefilter

test-e2e: filetrace
	@bash tests/smoke_e2e.sh

test: all
	@echo "Building and running PostData unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_postdata tests/test_postdata.cpp $(OUTPUT_DIR)/post.o $(OUTPUT_DIR)/exporter.o $(OUTPUT_DIR)/logger.o $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/prefilter.o $(LDFLAGS) $(TUILDFLAGS)
	@./tests/test_postdata

	@echo "Building and running filetrace runtime unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_filetrace tests/test_filetrace.cpp $(OUTPUT_DIR)/filetrace_runtime.o $(OUTPUT_DIR)/post.o $(OUTPUT_DIR)/exporter.o $(OUTPUT_DIR)/logger.o $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/prefilter.o $(LDFLAGS) $(TUILDFLAGS)
	@./tests/test_filetrace

	@echo "Building and running Logger unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_logger tests/test_logger.cpp $(OUTPUT_DIR)/logger.o $(LDFLAGS) -pthread
	@./tests/test_logger

	@echo "Building and running PrometheusExporter unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_exporter tests/test_exporter.cpp $(OUTPUT_DIR)/exporter.o $(OUTPUT_DIR)/bpf_prefilter_backend.o $(OUTPUT_DIR)/prefilter.o $(OUTPUT_DIR)/logger.o $(LDFLAGS)
	@./tests/test_exporter

	@echo "Building and running TraceStats unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_stats tests/test_stats.cpp $(OUTPUT_DIR)/stats.o $(LDFLAGS) -pthread
	@./tests/test_stats

	@echo "Building and running KernelPrefilter unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_prefilter tests/test_prefilter.cpp $(OUTPUT_DIR)/prefilter.o $(LDFLAGS) -pthread
	@./tests/test_prefilter

	@echo "Building and running TuiApp unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_tui tests/test_tui.cpp $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(LDFLAGS) $(TUILDFLAGS)
	@./tests/test_tui

	@echo "Building and running filetrace-tui entry unit tests"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -o tests/test_tui_main tests/test_tui_main.cpp $(OUTPUT_DIR)/tui_runtime.o $(OUTPUT_DIR)/tui.o $(OUTPUT_DIR)/stats.o $(OUTPUT_DIR)/logger.o $(LDFLAGS) $(TUILDFLAGS)
	@./tests/test_tui_main

ASAN_OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(ASAN_DIR)/%.o,$(wildcard $(SRC_DIR)/*.cpp))

$(ASAN_DIR)/filetrace.o: filetrace.skel.h

$(ASAN_DIR)/%.o: $(SRC_DIR)/%.cpp | $(ASAN_DIR)
	@echo "Compiling (ASan/UBSan) $< to $@ ..."
	@$(CLANGXX) -c $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -MMD -MP -o $@ $<

-include $(ASAN_OBJS:.o=.d)

test-asan-unit: $(ASAN_DIR)/logger.o $(ASAN_DIR)/stats.o $(ASAN_DIR)/prefilter.o
	@echo "Building and running Logger unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_logger tests/test_logger.cpp $(ASAN_DIR)/logger.o -pthread
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_logger

	@echo "Building and running TraceStats unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_stats tests/test_stats.cpp $(ASAN_DIR)/stats.o -pthread
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_stats

	@echo "Building and running KernelPrefilter unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_prefilter tests/test_prefilter.cpp $(ASAN_DIR)/prefilter.o -pthread
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_prefilter

test-asan: filetrace.skel.h test-asan-unit $(ASAN_DIR)/filetrace_runtime.o $(ASAN_DIR)/post.o $(ASAN_DIR)/exporter.o $(ASAN_DIR)/bpf_prefilter_backend.o $(ASAN_DIR)/tui.o $(ASAN_DIR)/tui_runtime.o $(ASAN_DIR)/tui_main.o $(ASAN_DIR)/prefilter.o
	@echo "Building and running PostData unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_postdata tests/test_postdata.cpp $(ASAN_DIR)/post.o $(ASAN_DIR)/exporter.o $(ASAN_DIR)/logger.o $(ASAN_DIR)/tui.o $(ASAN_DIR)/stats.o $(ASAN_DIR)/prefilter.o $(LDFLAGS) $(TUILDFLAGS)
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_postdata

	@echo "Building and running filetrace runtime unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_filetrace tests/test_filetrace.cpp $(ASAN_DIR)/filetrace_runtime.o $(ASAN_DIR)/post.o $(ASAN_DIR)/exporter.o $(ASAN_DIR)/logger.o $(ASAN_DIR)/tui.o $(ASAN_DIR)/stats.o $(ASAN_DIR)/prefilter.o $(LDFLAGS) $(TUILDFLAGS)
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_filetrace

	@echo "Building and running PrometheusExporter unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_exporter tests/test_exporter.cpp $(ASAN_DIR)/exporter.o $(ASAN_DIR)/bpf_prefilter_backend.o $(ASAN_DIR)/prefilter.o $(ASAN_DIR)/logger.o $(LDFLAGS)
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_exporter

	@echo "Building and running TuiApp unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_tui tests/test_tui.cpp $(ASAN_DIR)/tui.o $(ASAN_DIR)/stats.o $(LDFLAGS) $(TUILDFLAGS)
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_tui

	@echo "Building and running filetrace-tui entry unit tests (ASan/UBSan)"
	@$(CLANGXX) $(PROJ_CXXFLAGS) $(ASAN_FLAGS) $(CXXFLAGS) $(CINCLUDE) -o $(ASAN_DIR)/test_tui_main tests/test_tui_main.cpp $(ASAN_DIR)/tui_runtime.o $(ASAN_DIR)/tui.o $(ASAN_DIR)/stats.o $(ASAN_DIR)/logger.o $(LDFLAGS) $(TUILDFLAGS)
	@$(ASAN_ENV) ./$(ASAN_DIR)/test_tui_main

lint: filetrace.skel.h
	@if ! command -v $(CLANG_TIDY) >/dev/null 2>&1; then \
		echo "ERROR: $(CLANG_TIDY) not found in PATH" >&2; \
		exit 1; \
	fi
	@echo "Running $(CLANG_TIDY) on project sources ..."
	@$(CLANG_TIDY) $(CLANG_TIDY_FLAGS) $(LINT_SRCS) -- $(filter-out -ferror-limit=%,$(PROJ_CXXFLAGS)) $(CXXFLAGS) $(CINCLUDE)

DEADCODE_OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(DEADCODE_DIR)/%.o,$(wildcard $(SRC_DIR)/*.cpp))

$(DEADCODE_DIR)/filetrace.o: filetrace.skel.h

$(DEADCODE_DIR)/%.o: $(SRC_DIR)/%.cpp | $(DEADCODE_DIR)
	@echo "Compiling (deadcode) $< to $@ ..."
	@$(CLANGXX) -c $(PROJ_CXXFLAGS) $(DEADCODE_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) -MMD -MP -o $@ $<

-include $(DEADCODE_OBJS:.o=.d)

ifeq ($(UNAME_S),Linux)
check-deadcode: $(DEADCODE_OBJS)
	@echo "Checking dead code via --gc-sections ..."
	@LC_ALL=C $(CLANGXX) -fuse-ld=bfd $(PROJ_CXXFLAGS) $(DEADCODE_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) \
		-Wl,--gc-sections,--print-gc-sections \
		-o $(DEADCODE_DIR)/filetrace $(filter-out $(DEADCODE_DIR)/tui_main.o $(DEADCODE_DIR)/tui_runtime.o,$(DEADCODE_OBJS)) \
		$(LDFLAGS) $(TUILDFLAGS) 2>$(DEADCODE_DIR)/filetrace.gc.log || { cat $(DEADCODE_DIR)/filetrace.gc.log >&2; exit 1; }
	@LC_ALL=C $(CLANGXX) -fuse-ld=bfd $(PROJ_CXXFLAGS) $(DEADCODE_CXXFLAGS) $(CXXFLAGS) $(CINCLUDE) \
		-Wl,--gc-sections,--print-gc-sections \
		-o $(DEADCODE_DIR)/filetrace-tui $(DEADCODE_DIR)/tui_main.o $(DEADCODE_DIR)/tui_runtime.o $(DEADCODE_DIR)/tui.o $(DEADCODE_DIR)/stats.o $(DEADCODE_DIR)/logger.o \
		$(LDFLAGS) $(TUILDFLAGS) 2>$(DEADCODE_DIR)/filetrace-tui.gc.log || { cat $(DEADCODE_DIR)/filetrace-tui.gc.log >&2; exit 1; }
	@awk -v dir="$(DEADCODE_DIR)/" ' \
		function is_project_dead_sec(sec) { \
			if (sec !~ /^\.(text|data|bss)\./) return 0; \
			if (index(sec, "[") > 0) return 0; \
			if (sec ~ /^\.data\.(rel\.ro|DW\.ref)\./) return 0; \
			sym = sec; sub(/^\.(text|data|bss)\./, "", sym); \
			if (sym ~ /^(_ZNSt|_ZNKSt|_ZSt|_ZN9__gnu_cxx|_ZNK9__gnu_cxx|_ZN8nlohmann|_ZNK8nlohmann|_ZN7httplib|_ZNK7httplib|_ZN10prometheus|_ZNK10prometheus|_ZTI|_ZTS|_ZTV|_ZGV|__clang_call_terminate|_GLOBAL__sub_I_|_ZL[0-9]+__gthread_)/) return 0; \
			if (sym ~ /^(_ZN6Logger(4info|4warn|5debug|5error)ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPKci|_ZN6Logger9get_levelEv|_ZN18PrometheusExporter11inc_counterERN10prometheus7CounterEd|_ZN18PrometheusExporter9add_gaugeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES7_RKSt3mapIS5_S5_St4lessIS5_ESaISt4pairIS6_S5_EEE|_ZN18PrometheusExporter13add_histogramERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES7_RKSt6vectorIdSaIdEERKSt3mapIS5_S5_St4lessIS5_ESaISt4pairIS6_S5_EEE|_ZN8PostDataC2Ev|_ZN8PostData22is_http_server_runningEv|_ZN8PostData13WriteCallbackEPvmmS0_|_ZN8PostData14is_valid_eventER5event|_ZN8PostData17convert_to_stringB5cxx11ER5event|_ZN8PostData13update_configERKN8nlohmann.*|_Z18tui_get_active_appv|_Z29filetrace_invalid_event_countv|_Z29filetrace_is_reload_requestedv|_Z30filetrace_set_reload_requestedb)$$/) return 0; \
			return 1; \
		} \
		function is_shared_obj(obj) { \
			return (obj == dir "tui.o" || obj == dir "stats.o" || obj == dir "logger.o"); \
		} \
		{ \
			if (tolower($$0) !~ /removing unused section/) next; \
			n = split($$0, a, "\x27"); \
			if (n < 4) next; \
			if (FILENAME == dir "filetrace.gc.log") parsed_ft++; \
			else parsed_tui++; \
			sec = a[2]; obj = a[4]; \
			if (index(obj, dir) != 1) next; \
			if (!is_project_dead_sec(sec)) next; \
			key = obj ":" sec; \
			if (FILENAME == dir "filetrace.gc.log") ft[key] = 1; \
			else tui[key] = 1; \
			seen[key] = obj; \
		} \
		END { \
			if (parsed_ft == 0 || parsed_tui == 0) { \
				print "ERROR: failed to parse GNU ld --print-gc-sections output (filetrace=" parsed_ft+0 ", filetrace-tui=" parsed_tui+0 ")" > "/dev/stderr"; \
				exit 1; \
			} \
			found = 0; \
			for (k in seen) { \
				obj = seen[k]; \
				if (is_shared_obj(obj)) { \
					if (ft[k] && tui[k]) { print "DEADCODE: " k; found = 1; } \
				} else { \
					print "DEADCODE: " k; found = 1; \
				} \
			} \
			if (found) exit 1; \
			print "PASS: no unused project functions/data found by --gc-sections"; \
		} \
	' $(DEADCODE_DIR)/filetrace.gc.log $(DEADCODE_DIR)/filetrace-tui.gc.log
else
check-deadcode:
	@echo "ERROR: check-deadcode requires Linux (GNU ld --gc-sections); current OS is $(UNAME_S)" >&2
	@exit 1
endif

check-slow: test test-asan lint check-deadcode
	@if [ "$$(id -u)" -eq 0 ]; then \
		$(MAKE) test-e2e; \
	elif [ "$(REQUIRE_E2E)" = "1" ]; then \
		echo "ERROR: test-e2e requires root privileges (REQUIRE_E2E=1)" >&2; \
		exit 1; \
	else \
		echo "NOTE: skipping test-e2e (requires root privileges; run as root or set REQUIRE_E2E=1 to enforce)"; \
	fi

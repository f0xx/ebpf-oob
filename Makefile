# CMake with the Ninja generator is the build. This file only invokes it.
BUILD := build

.PHONY: all test check test-asan test-tsan
all:
	cmake -G Ninja -S . -B $(BUILD)
	cmake --build $(BUILD)

test check: all
	cmake --build $(BUILD) --target check

test-asan:
	testing/scripts/sanitizers.sh address

test-tsan:
	testing/scripts/sanitizers.sh thread

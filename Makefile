# CMake with the Ninja generator is the build. This file only invokes it.
BUILD := build

.PHONY: all test check
all:
	cmake -G Ninja -S . -B $(BUILD)
	cmake --build $(BUILD)

test check: all
	cmake --build $(BUILD) --target check

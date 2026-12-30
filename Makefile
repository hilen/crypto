.DEFAULT_GOAL := crypto
include ../tooling/packages.mk

.PHONY: test
test: crypto
	"$(PACKAGE_COMPILER)" test tests/integration
	"$(PACKAGE_COMPILER)" run tests/extensions
	"$(PACKAGE_COMPILER)" run tests/shorts
	"$(PACKAGE_COMPILER)" run tests/signatures

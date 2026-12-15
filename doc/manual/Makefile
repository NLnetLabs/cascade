# Minimal makefile for Sphinx documentation
#

# You can set these variables from the command line.
SPHINXOPTS    =
SPHINXBUILD   = LANG= poetry run sphinx-build
SPHINXPROJ    = CascadeUserManual
SOURCEDIR     = source
BUILDDIR      = build
BUILD_DATE    = "Jan 01, 2026"

SPHINXAUTOBUILD     = LANG= poetry run sphinx-autobuild
SPHINXAUTOBUILDOPTS =
AUTOBUILDDIR        = build/live

# Put it first so that "make" without argument is like "make help".
help:
	@$(SPHINXBUILD) -M help "$(SOURCEDIR)" "$(BUILDDIR)" $(SPHINXOPTS) $(O)

.PHONY: help buildenv deps update-deps live Makefile

buildenv:
	python --version
	pip --version
	poetry --version
	env
	LANG= locale

deps:
	poetry sync --with livehtml --no-root

update-deps:
	poetry update --sync --with livehtml

live: deps
	@$(SPHINXAUTOBUILD) $(SPHINXAUTOBUILDOPTS) "$(SOURCEDIR)" "$(AUTOBUILDDIR)" $(SPHINXOPTS) $(O)

# Catch-all target: route all unknown targets to Sphinx using the new
# "make mode" option.  $(O) is meant as a shortcut for $(SPHINXOPTS).
%: Makefile deps
	@$(SPHINXBUILD) -M $@ "$(SOURCEDIR)" "$(BUILDDIR)" $(SPHINXOPTS) $(O) -D today=$(BUILD_DATE)

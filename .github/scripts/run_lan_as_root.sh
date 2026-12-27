#!/bin/sh
# Cargo's runner in CI on macOS: the test program of tests/lan.rs as root, any other as it is.
case "${1##*/}" in
  lan-*) exec sudo -E "$@" ;;
  *) exec "$@" ;;
esac

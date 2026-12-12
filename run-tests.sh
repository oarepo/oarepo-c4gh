#!/bin/bash

set -e

OAREPO_VERSION="${OAREPO_VERSION:-12}"

VENV=".venv"

if test -d $VENV ; then
  rm -rf $VENV
fi

python3 -m venv $VENV
. $VENV/bin/activate
pip install -U setuptools pip wheel pytest pytest-cov

apt install build-essential
apt install libpcsclite-dev python3-dev

#echo "Installing oarepo version $OAREPO_VERSION"
#pip install "oarepo==${OAREPO_VERSION}.*"
pip install -e ".[tests]"
pip install -e ".[yubikey]"

pytest -v -x tests

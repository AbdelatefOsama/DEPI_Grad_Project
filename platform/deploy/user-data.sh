#!/bin/bash
# EC2 user data (Amazon Linux 2023) for the platform instance in an app subnet.
# Downloads the release from the platform bucket (through the S3 gateway endpoint) and installs it.
set -euo pipefail
BUCKET="niletech-security-platform-048364544950"
VERSION="1.3.1"

dnf install -y -q unzip
mkdir -p /opt/niletech-release && cd /opt/niletech-release
aws s3 cp "s3://${BUCKET}/releases/niletech-security-platform-${VERSION}.zip" release.zip
aws s3 cp "s3://${BUCKET}/releases/niletech-security-platform-${VERSION}.zip.sha256" release.zip.sha256
# Refuse to install a package whose checksum doesn't match the one published with it.
echo "$(cut -d' ' -f1 release.zip.sha256)  release.zip" | sha256sum --check --strict
rm -rf "niletech-security-platform-${VERSION}" && unzip -q release.zip
cd "niletech-security-platform-${VERSION}"
./deploy/install.sh

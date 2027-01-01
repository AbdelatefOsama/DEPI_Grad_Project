Terraform deploys the NileTech security platform from a release zip in this folder:

    release/niletech-security-platform-1.3.1.zip

Build it from the source in [platform/](../platform) (needs Python 3.11+ and pip):

    python platform/build_release.py

The script vendors boto3 and PyMySQL into the package (the servers have no access to PyPI) and writes the zip here.
Terraform uploads it to the private release bucket together with its SHA-256, and the platform instance refuses to
install a package whose checksum does not match. Zips are git-ignored.

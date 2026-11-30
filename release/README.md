Put the NileTech security platform release here before `terraform apply`:

    release/niletech-security-platform-1.3.0.zip

Terraform uploads it to the private release bucket together with its SHA-256, and the platform
instance refuses to install a package whose checksum does not match. Zips are git-ignored.

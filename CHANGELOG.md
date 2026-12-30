# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-30

### Changed

- `getRecommendedOutputFormat` now always recommends PNG. It used to recommend WebP wherever `OffscreenCanvas` exists, which now includes Deno,
  although WebP output is not guaranteed to be lossless in every runtime. `useWebP` is kept but is always `false`
- Updated `@cross/image` to 0.5.1, which includes decoder security fixes, interlaced, indexed and 16-bit PNG decoding, and QOI support

### Fixed

- Extracting text from an image without hidden text no longer hangs or allocates gigabytes. `extractTextFromImage` and `extractTextFromImageFrames`
  now check the length header against the image capacity and throw a clear error

### Documentation

- Documented that GIF output only keeps hidden data when the image fits in a 256-color palette
- Corrected the release years of 0.3.0 to 0.3.2

## [0.3.2] - 2025-12-29

### Fixed

- Fixed repository URL case mismatch in package.json (Pinta365 vs pinta365) to match GitHub repository for npm provenance verification

## [0.3.1] - 2025-12-29

### Fixed

- Fixed GitHub Actions workflow for automated npm publishing
  - Updated npm to version 11.5.1+ (required for OIDC authentication)
  - Properly configured OIDC authentication for npm Trusted Publisher support
  - Streamlined npm publishing process with better error handling

### Changed

- Improved npm publishing workflow reliability and automation

## [0.3.0] - 2025-12-28

### Added

- Animated GIF support with multi-frame embedding modes
  - `"first"` mode: Embed only in the first frame (recommended for most cases)
  - `"all"` mode: Embed the same message in all frames
  - `"split"` mode: Distribute message across frames (useful for large messages)
- Proper frame handling for partial frames, transparency, and disposal methods
- npm package availability - now installable via npm, yarn, pnpm, and bun
- Comprehensive installation instructions for both JSR and npm

### Changed

- Enhanced GIF encoding to properly handle partial frames with correct offsets, dimensions, and transparency
- Improved capacity calculation for multi-frame images
- Updated documentation with installation instructions for all package managers
- Removed Node.js zlib fallback (Node.js 18+ supports CompressionStream natively)

### Fixed

- Fixed GIF encoder to properly handle partial frames with transparency
- Improved frame capacity calculation for multi-frame images
- Enhanced error messages with helpful suggestions

[unreleased]: https://github.com/Pinta365/steganography/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Pinta365/steganography/compare/v.0.3.2...v0.4.0
[0.3.2]: https://github.com/Pinta365/steganography/compare/v0.3.1...v.0.3.2
[0.3.1]: https://github.com/Pinta365/steganography/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Pinta365/steganography/compare/v0.2.0...v0.3.0

// swift-tools-version: 6.2
import PackageDescription

let serverPlatforms: [Platform] = [
  .macOS, .linux, .windows, .iOS, .tvOS, .watchOS, .visionOS,
]

let package = Package(
  name: "web-security",
  platforms: [
    .macOS(.v13),
    .iOS(.v16),
  ],
  products: [
    .library(
      name: "WebSecurity",
      targets: ["WebSecurity"])
  ],
  dependencies: [
    .package(url: "https://github.com/apple/swift-crypto.git", from: "4.2.0"),
    .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.0.0"),
  ],
  targets: [
    .target(
      name: "Argon2",
      dependencies: [
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "CryptoExtras", package: "swift-crypto"),
      ],
      swiftSettings: [
        .define("SERVER", .when(platforms: serverPlatforms)),
      ]),
    .target(
      name: "WebSecurity",
      dependencies: [
        "Argon2",
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "JWTKit", package: "jwt-kit"),
      ],
      swiftSettings: [
        .define("SERVER", .when(platforms: serverPlatforms)),
      ]),
    .testTarget(
      name: "WebSecurityTests",
      dependencies: ["WebSecurity"]),
  ]
)

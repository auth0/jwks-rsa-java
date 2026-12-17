# Change Log

## [0.24.3](https://github.com/auth0/jwks-rsa-java/tree/0.24.3) (2026-12-17)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.24.2...0.24.3)

**Added**
- bump: guava to 33.8.0-jre [\#306](https://github.com/auth0/jwks-rsa-java/pull/306) ([tanya732](https://github.com/tanya732))
- fix: bump jackson-databind to 2.23.1 [\#301](https://github.com/auth0/jwks-rsa-java/pull/301) ([tanya732](https://github.com/tanya732))

## [0.24.2](https://github.com/auth0/jwks-rsa-java/tree/0.24.2) (2026-10-29)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.24.1...0.24.2)

**Added**
- chore: bump jackson [\#278](https://github.com/auth0/jwks-rsa-java/pull/278) ([tanya732](https://github.com/tanya732))
- add key-rotation tests and docs for JWKS refresh-on-miss [\#277](https://github.com/auth0/jwks-rsa-java/pull/277) ([tanya732](https://github.com/tanya732))

**Security**
-  fix: bump jackson-databind to 2.22.4 and guava to 33.7.2-jre [\#288](https://github.com/auth0/jwks-rsa-java/pull/288) ([tanya732](https://github.com/tanya732))

## [0.24.1](https://github.com/auth0/jwks-rsa-java/tree/0.24.1) (2026-05-15)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.24.0...0.24.1)

**Added**
- Chore: Add Automatic-Module-Name to JAR manifest [\#258](https://github.com/auth0/jwks-rsa-java/pull/258) ([tanya732](https://github.com/tanya732))

## [0.24.0](https://github.com/auth0/jwks-rsa-java/tree/0.24.0) (2026-05-07)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.23.1...0.24.0)

**Added**
- Feat: Allow custom HTTP client for JWKS fetching  [\#256](https://github.com/auth0/jwks-rsa-java/pull/256) ([tanya732](https://github.com/tanya732))

## [0.23.1](https://github.com/auth0/jwks-rsa-java/tree/0.23.1) (2026-04-21)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.23.0...0.23.1)

**Added**
- Chore: Bump guava dependency [\#253](https://github.com/auth0/jwks-rsa-java/pull/253) ([tanya732](https://github.com/tanya732))

## [0.23.0](https://github.com/auth0/jwks-rsa-java/tree/0.23.0) (2025-08-11)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.22.2...0.23.0)

**Added**
- Feat: Added Cache Implementation [\#221](https://github.com/auth0/jwks-rsa-java/pull/221) ([tanya732](https://github.com/tanya732))

## [0.22.2](https://github.com/auth0/jwks-rsa-java/tree/0.22.2) (2025-06-17)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.22.1...0.22.2)

**Added**
- fix: bumps guava patch to unblock android users [\#210](https://github.com/auth0/jwks-rsa-java/pull/210) ([tanya732](https://github.com/tanya732))

## [0.22.1](https://github.com/auth0/jwks-rsa-java/tree/0.22.1) (2023-07-28)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.22.0...0.22.1)

**Security**
- Update to Guava 32.1.1 [\#184](https://github.com/auth0/jwks-rsa-java/pull/184) ([jimmyjames](https://github.com/jimmyjames))

**Changed**
- Update and pin Gradle workflow actions [\#182](https://github.com/auth0/jwks-rsa-java/pull/182) ([evansims](https://github.com/evansims))
- Update dependencies [\#175](https://github.com/auth0/jwks-rsa-java/pull/175) ([jimmyjames](https://github.com/jimmyjames))
- Update JavaDocs with default caching behavior [\#179](https://github.com/auth0/jwks-rsa-java/pull/179) ([msailes](https://github.com/msailes))

## [0.22.0](https://github.com/auth0/jwks-rsa-java/tree/0.22.0) (2023-02-10)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.21.3...0.22.0)

**Fixed**
- Throw proper exception from cached provider [\#169](https://github.com/auth0/jwks-rsa-java/pull/169) ([jimmyjames](https://github.com/jimmyjames))

## [0.21.3](https://github.com/auth0/jwks-rsa-java/tree/0.21.3) (2023-01-11)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.21.2...0.21.3)

This patch release uses an updated signing key for verification as part of our commitment to best security practices.
Please review [the README note for additional details.](https://github.com/auth0/jwks-rsa-java/blob/master/README.md)

**Security**
- Bump `jackson-databind` dependency to 2.13.4.2 [\#162](https://github.com/auth0/jwks-rsa-java/pull/162) ([evansims](https://github.com/evansims))

**Changed**
- Update Gradle wrapper to 6.9.2 [\#156](https://github.com/auth0/jwks-rsa-java/pull/156) ([jimmyjames](https://github.com/jimmyjames))

## [0.21.2](https://github.com/auth0/jwks-rsa-java/tree/0.21.2) (2022-09-15)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.21.1...0.21.2)

**Changed**
- Update Gradle OSS plugin [\#154](https://github.com/auth0/jwks-rsa-java/pull/154) ([jimmyjames](https://github.com/jimmyjames))

**Fixed**
- Clarify that getting a JWK is a synchronous operation [\#151](https://github.com/auth0/jwks-rsa-java/pull/151) ([jimmyjames](https://github.com/jimmyjames))
- [SDK-3623] Fix ECPoint construction for getting public key [\#153](https://github.com/auth0/jwks-rsa-java/pull/153) ([jimmyjames](https://github.com/jimmyjames))

## [0.21.1](https://github.com/auth0/jwks-rsa-java/tree/0.21.1) (2022-03-30)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.21.0...0.21.1)

**Security**
- Security: Bump `jackson-databind` to 2.13.2.2 [\#144](https://github.com/auth0/jwks-rsa-java/pull/144) ([evansims](https://github.com/evansims))

## [0.21.0](https://github.com/auth0/jwks-rsa-java/tree/0.21.0) (2022-03-14)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.20.2...0.21.0)

**Security**
- Bump `jackson-databind` dependency to 2.13.2 [\#142](https://github.com/auth0/jwks-rsa-java/pull/142) ([evansims](https://github.com/evansims))

## [0.20.2](https://github.com/auth0/jwks-rsa-java/tree/0.20.2) (2022-02-01)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.20.1...0.20.2)

**Changed**
- Configure cache with TimeUnit instead of Duration [\#140](https://github.com/auth0/jwks-rsa-java/pull/140) ([jimmyjames](https://github.com/jimmyjames))

## [0.20.1](https://github.com/auth0/jwks-rsa-java/tree/0.20.1) (2022-01-17)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.20.0...0.20.1)

**Security**
- Update jackson dependency [\#138](https://github.com/auth0/jwks-rsa-java/pull/138) ([poovamraj](https://github.com/poovamraj))

## [0.20.0](https://github.com/auth0/jwks-rsa-java/tree/0.20.0) (2021-10-11)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.19.0...0.20.0)

**Added**
- Expose read/connect timeouts in the JwkProviderBuilder class [\#133](https://github.com/auth0/jwks-rsa-java/pull/133) ([lbalmaceda](https://github.com/lbalmaceda))

**Changed**
- Use Duration in JwkProviderBuilder [\#130](https://github.com/auth0/jwks-rsa-java/pull/130) ([ghostd](https://github.com/ghostd))

## [0.19.0](https://github.com/auth0/jwks-rsa-java/tree/0.19.0) (2021-07-05)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.18.0...0.19.0)

**Changed**
- Update OSS release plugin version [\#129](https://github.com/auth0/jwks-rsa-java/pull/129) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.18.0](https://github.com/auth0/jwks-rsa-java/tree/0.18.0) (2021-05-10)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.17.1...0.18.0)

**Changed**
- Remove bintray gradle plugin [\#124](https://github.com/auth0/jwks-rsa-java/pull/124) ([lbalmaceda](https://github.com/lbalmaceda))
- Remove Guava usage where possible [\#121](https://github.com/auth0/jwks-rsa-java/pull/121) ([XakepSDK](https://github.com/XakepSDK))

## [0.17.1](https://github.com/auth0/jwks-rsa-java/tree/0.17.1) (2021-04-19)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.17.0...0.17.1)
**Closed issues**
- Remove commons-codec dependency [\#118](https://github.com/auth0/jwks-rsa-java/issues/118)

**Changed**
- Update OSS publishing plugin [\#122](https://github.com/auth0/jwks-rsa-java/pull/122) ([jimmyjames](https://github.com/jimmyjames))

## [0.17.0](https://github.com/auth0/jwks-rsa-java/tree/0.17.0) (2021-02-26)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.16.0...0.17.0)

**Added**
- Allow setting of custom headers [\#115](https://github.com/auth0/jwks-rsa-java/pull/115) ([jimmyjames](https://github.com/jimmyjames))

## [0.16.0](https://github.com/auth0/jwks-rsa-java/tree/0.16.0) (2021-02-22)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.15.0...0.16.0)

**Added**
- Support Elliptic Curve public keys [\#110](https://github.com/auth0/jwks-rsa-java/pull/110) ([JesseEstum](https://github.com/JesseEstum))

**Fixed**
- toString should return kty instead of kyt [\#108](https://github.com/auth0/jwks-rsa-java/pull/108) ([pevers](https://github.com/pevers))

## [0.15.0](https://github.com/auth0/jwks-rsa-java/tree/0.15.0) (2020-11-16)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.14.1...0.15.0)

**Changed**
- Target Java 8 [\#105](https://github.com/auth0/jwks-rsa-java/pull/105) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.14.1](https://github.com/auth0/jwks-rsa-java/tree/0.14.1) (2020-11-05)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.14.0...0.14.1)

**Security**
- Update dependencies [\#103](https://github.com/auth0/jwks-rsa-java/pull/103) ([jimmyjames](https://github.com/jimmyjames))

## [0.14.0](https://github.com/auth0/jwks-rsa-java/tree/0.14.0) (2020-09-29)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.13.0...0.14.0)

**Added**
- Add proxy [\#94](https://github.com/auth0/jwks-rsa-java/pull/94) ([JosephWitthuhnTR](https://github.com/JosephWitthuhnTR))

## [0.13.0](https://github.com/auth0/jwks-rsa-java/tree/0.13.0) (2020-08-26)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.12.0...0.13.0)

**Removed**
- remove commons-io dependency [\#95](https://github.com/auth0/jwks-rsa-java/pull/95) ([Jaxsun](https://github.com/Jaxsun))

## [0.12.0](https://github.com/auth0/jwks-rsa-java/tree/0.12.0) (2020-06-25)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.11.0...0.12.0)

**Added**
- Add NetworkException, docs and tests [\#89](https://github.com/auth0/jwks-rsa-java/pull/89) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.11.0](https://github.com/auth0/jwks-rsa-java/tree/0.11.0) (2020-02-14)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.10.0...0.11.0)

**Changed**
- Update Gradle version to 6.1.1 [\#84](https://github.com/auth0/jwks-rsa-java/pull/84) ([PaulDaviesC](https://github.com/PaulDaviesC))

## [0.10.0](https://github.com/auth0/jwks-rsa-java/tree/0.10.0) (2020-02-11)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.9.0...0.10.0)

**Changed**
- Set default cache expiration time to 10 minutes [\#82](https://github.com/auth0/jwks-rsa-java/pull/82) ([jimmyjames](https://github.com/jimmyjames))

## [0.9.0](https://github.com/auth0/jwks-rsa-java/tree/0.9.0) (2019-09-26)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.8.3...0.9.0)

**Changed**
- Improve ObjectMapper use [\#68](https://github.com/auth0/jwks-rsa-java/pull/68) ([skjolber](https://github.com/skjolber))
- Concatenate JWKS path with existing path on domain if present [\#67](https://github.com/auth0/jwks-rsa-java/pull/67) ([ltj](https://github.com/ltj))

**Security**
- Update jackson-databind to address CVE [\#72](https://github.com/auth0/jwks-rsa-java/pull/72) ([jimmyjames](https://github.com/jimmyjames))

## [0.8.3](https://github.com/auth0/jwks-rsa-java/tree/0.8.3) (2019-08-15)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.8.2...0.8.3)

**Security**
- Update dependencies [\#65](https://github.com/auth0/jwks-rsa-java/pull/65) ([jimmyjames](https://github.com/jimmyjames))

## [0.8.2](https://github.com/auth0/jwks-rsa-java/tree/0.8.2) (2019-05-22)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.8.1...0.8.2)

**Security**
- Fix security issue with jackson-databind [\#63](https://github.com/auth0/jwks-rsa-java/pull/63) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.8.1](https://github.com/auth0/jwks-rsa-java/tree/0.8.1) (2019-05-02)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.8.0...0.8.1)

**Fixed**
- Add content-type header to the jwks request [\#59](https://github.com/auth0/jwks-rsa-java/pull/59) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.8.0](https://github.com/auth0/jwks-rsa-java/tree/0.8.0) (2019-03-28)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.7.0...0.8.0)

**Added**
- Expose getAll() publicly on UrlJwkProvider [\#38](https://github.com/auth0/jwks-rsa-java/pull/38) ([kampka](https://github.com/kampka))
- change visibility to public on fromValues method in Jwk [\#36](https://github.com/auth0/jwks-rsa-java/pull/36) ([underscorenico](https://github.com/underscorenico))

**Changed**
- Update guava to version 27.0.1-jre [\#54](https://github.com/auth0/jwks-rsa-java/pull/54) ([golszewski86](https://github.com/golszewski86))

## [0.7.0](https://github.com/auth0/jwks-rsa-java/tree/0.7.0) (2019-01-03)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.6.1...0.7.0)

**Changed**
- Throw correct exception when key is not of type RSA [\#48](https://github.com/auth0/jwks-rsa-java/pull/48) ([lbalmaceda](https://github.com/lbalmaceda))

**Security**
- Bump jackson-databind to patch security issues [\#49](https://github.com/auth0/jwks-rsa-java/pull/49) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.6.1](https://github.com/auth0/jwks-rsa-java/tree/0.6.1) (2018-10-24)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.6.0...0.6.1)

**Security**
- Use latest jackson-databind dependency [\#43](https://github.com/auth0/jwks-rsa-java/pull/43) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.6.0](https://github.com/auth0/jwks-rsa-java/tree/0.6.0) (2018-07-18)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.5.0...0.6.0)

**Changed**
- Optional kid on single item JWK sets [\#32](https://github.com/auth0/jwks-rsa-java/pull/32) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.5.0](https://github.com/auth0/jwks-rsa-java/tree/0.5.0) (2018-06-13)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/0.4.0...0.5.0)
**Closed issues**
- Improve release procedure [\#29](https://github.com/auth0/jwks-rsa-java/issues/29)

**Added**
- Optional support for connection / read timeout [\#27](https://github.com/auth0/jwks-rsa-java/pull/27) ([skjolber](https://github.com/skjolber))

**Fixed**
- Improve release procedure [\#30](https://github.com/auth0/jwks-rsa-java/pull/30) ([lbalmaceda](https://github.com/lbalmaceda))

**Security**
- [Snyk] Fix for 6 vulnerable dependencies [\#28](https://github.com/auth0/jwks-rsa-java/pull/28) ([crew-security](https://github.com/crew-security))
- bump commons-io due to security vulnerabilities in that library [\#26](https://github.com/auth0/jwks-rsa-java/pull/26) ([ryber](https://github.com/ryber))

## [0.4.0](https://github.com/auth0/jwks-rsa-java/tree/jwks-rsa-0.4.0) (2018-04-27)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/jwks-rsa-0.3.0...jwks-rsa-0.4.0)

**Added**
- Added url constructor to JwkProviderBuilder [\#22](https://github.com/auth0/jwks-rsa-java/pull/22) ([darthvalinor](https://github.com/darthvalinor))

## [0.3.0](https://github.com/auth0/jwks-rsa-java/tree/jwks-rsa-0.3.0) (2017-11-10)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/jwks-rsa-0.2.0...jwks-rsa-0.3.0)

**Changed**
- Parse 'key_ops' as an Array rather than a String [\#13](https://github.com/auth0/jwks-rsa-java/pull/13) ([chadramsey](https://github.com/chadramsey))
- Remove algorithm (alg tag) from mandatory Jwk attributes [\#10](https://github.com/auth0/jwks-rsa-java/pull/10) ([Colin-b](https://github.com/Colin-b))

## [0.2.0](https://github.com/auth0/jwks-rsa-java/tree/jwks-rsa-0.2.0) (2016-12-05)
[Full Changelog](https://github.com/auth0/jwks-rsa-java/compare/jwks-rsa-0.1.0...jwks-rsa-0.2.0)

**Added**
- Add Rate Limit provider [\#1](https://github.com/auth0/jwks-rsa-java/pull/1) ([lbalmaceda](https://github.com/lbalmaceda))

**Changed**
- Refactor JwkProviderBuilder [\#2](https://github.com/auth0/jwks-rsa-java/pull/2) ([lbalmaceda](https://github.com/lbalmaceda))
- Replace ExecutorService with primitive counters. [\#3](https://github.com/auth0/jwks-rsa-java/pull/3) ([lbalmaceda](https://github.com/lbalmaceda))

## [0.1.0](https://github.com/auth0/jwks-rsa-java/tree/jwks-rsa-0.1.0) (2016-08-30)

JSON Web Token Set parser library for Java. Initial release.



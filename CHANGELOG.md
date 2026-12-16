## [5.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/5.0.0...5.0.1) (2026-12-16)


### Bug Fixes

* keep host verification on when verifyHost is null ([10cb0ae](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/10cb0ae19aa3f90f8156b25b6e0530dcc2026516))
* verify the Keycloak server certificate and hostname by default ([67a2521](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/67a2521bd5e70ee230eb334763e907c8714a7730))

# [5.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/4.0.0...5.0.0) (2026-09-14)


### Features

* add token exchange support for Keycloak resource ([8c131a0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/8c131a014a7313c89c78afffb3480678e4690043))


### BREAKING CHANGES

* requires APIM 4.12.18 or later. The resource now references
resource-oauth2-provider-api 1.6.0 types in its class signature, so on a
gateway shipping 1.5.1 (APIM 4.12.0 to 4.12.17) the class fails to load and
the resource, including introspection, is not instantiated. Pinning the
dependency does not change that: it only affects the compile classpath.

# [4.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/3.0.1...4.0.0) (2026-06-23)


### Bug Fixes

* update gravitee-parent (customlog) ([406f3e1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/406f3e11a9d49309a16330ed76d8eb766c9d8b0c))


### Features

* upgrade to Vertx 5 ([d0828b6](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/d0828b6713042c5af4378b744e1fe6ec0a245243))


### BREAKING CHANGES

* upgrade to Vertx5

## [3.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/3.0.0...3.0.1) (2026-04-15)


### Bug Fixes

* include the scopes when returning the protected resource metadata from the oauth2 policy ([b9c3c78](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/b9c3c7860614212a04fdff09596d23e2a20c9513))

# [3.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/2.1.0...3.0.0) (2025-12-11)


### Bug Fixes

* return an empty list instead of null for the OAuth2ResourceMetadata.scopesSupported ([2647bd2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/2647bd2c185501211a037007055e073648ab6193))


### Documentation

* update the README.adoc file after breaking change ([3605eec](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/3605eece7344c7e153e3bbecd19cf1e5dbb28c5e))


### Features

* add the OAuth2KeycloakResource.getProtectedResourceMetadata() method ([33a2ab4](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/33a2ab49696dceb8f26e375f40a5d3af94de1644))


### BREAKING CHANGES

* require APIM 4.10.x

# [3.0.0-alpha.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/3.0.0-alpha.1...3.0.0-alpha.2) (2025-12-09)


### Bug Fixes

* return an empty list instead of null for the OAuth2ResourceMetadata.scopesSupported ([cd4498d](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/cd4498d049416783bec28903838fe97fba4caf1f))

# [3.0.0-alpha.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/2.1.0...3.0.0-alpha.1) (2025-12-05)


### Documentation

* update the README.adoc file after breaking change ([6ea6071](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/6ea6071f83d489fc3b4815770f7302f994896d99))


### Features

* add the OAuth2KeycloakResource.getProtectedResourceMetadata() method ([2127f74](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/2127f744c98be4fe5b3447c98e67b4caf810a14c))


### BREAKING CHANGES

* require APIM 4.10.x

# [2.1.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/2.0.0...2.1.0) (2024-07-11)


### Features

* rework schema-form to use new GioJsonSchema Ui component ([3b28e3d](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/3b28e3ddea56eff7b6c72ebdb99682029df18c2f))

# [2.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/1.9.2...2.0.0) (2024-06-28)


### Bug Fixes

* **keycloak:** Update keycloak version + dependencies upgrade to support 4.x ([0f1050c](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/0f1050c52999a8a9f44c15364aece712128ec058))


### chore

* bump dependencies ([610c404](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/610c404ca46a7a57a4e8f2cce11af43ff56b09e6))


### BREAKING CHANGES

* require JDK 17

## [1.9.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/compare/1.9.1...1.9.2) (2022-05-02)


### Bug Fixes

* This commit doesn't fix any bugs and was made in order to  a release and so fix publication on download website.
 ([df2ee86](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-keycloak/commit/df2ee8695cf0210fe76bfaa555170eba76c1203d))

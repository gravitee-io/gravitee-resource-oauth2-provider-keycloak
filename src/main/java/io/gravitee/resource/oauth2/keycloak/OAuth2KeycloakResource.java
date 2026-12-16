/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.resource.oauth2.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.gravitee.common.http.HttpHeaders;
import io.gravitee.common.http.HttpStatusCode;
import io.gravitee.common.http.MediaType;
import io.gravitee.common.utils.UUID;
import io.gravitee.gateway.api.handler.Handler;
import io.gravitee.node.api.Node;
import io.gravitee.node.api.utils.NodeUtils;
import io.gravitee.resource.oauth2.api.OAuth2Resource;
import io.gravitee.resource.oauth2.api.OAuth2ResourceException;
import io.gravitee.resource.oauth2.api.OAuth2ResourceMetadata;
import io.gravitee.resource.oauth2.api.OAuth2Response;
import io.gravitee.resource.oauth2.api.openid.UserInfoResponse;
import io.gravitee.resource.oauth2.api.tokenexchange.TokenExchangeRequest;
import io.gravitee.resource.oauth2.api.tokenexchange.TokenExchangeResponse;
import io.gravitee.resource.oauth2.keycloak.configuration.OAuth2KeycloakResourceConfiguration;
import io.vertx.core.Vertx;
import io.vertx.core.http.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import lombok.AccessLevel;
import lombok.CustomLog;
import lombok.Setter;
import org.keycloak.adapters.KeycloakDeployment;
import org.keycloak.adapters.KeycloakDeploymentBuilder;
import org.keycloak.adapters.rotation.AdapterTokenVerifier;
import org.keycloak.common.VerificationException;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.adapters.config.AdapterConfig;
import org.keycloak.util.JsonSerialization;
import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author GraviteeSource Team
 */
@CustomLog
public class OAuth2KeycloakResource extends OAuth2Resource<OAuth2KeycloakResourceConfiguration> implements ApplicationContextAware {

    private static final String KEYCLOAK_INTROSPECTION_ENDPOINT = "/protocol/openid-connect/token/introspect";
    private static final String KEYCLOAK_USERINFO_ENDPOINT = "/protocol/openid-connect/userinfo";
    private static final String KEYCLOAK_TOKEN_ENDPOINT = "/protocol/openid-connect/token";
    private static final String TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";

    private static final String HTTPS_SCHEME = "https";

    private static final String AUTHORIZATION_HEADER_BASIC_SCHEME = "Basic ";
    private static final String AUTHORIZATION_HEADER_BEARER_SCHEME = "Bearer ";
    private static final char AUTHORIZATION_HEADER_VALUE_BASE64_SEPARATOR = ':';

    private ApplicationContext applicationContext;

    private final Map<Thread, HttpClient> httpClients = new ConcurrentHashMap<>();

    private HttpClientOptions httpClientOptions;

    private Vertx vertx;

    private String introspectionEndpointURI;
    private String introspectionEndpointAuthorization;
    private String userInfoEndpointURI;
    private String tokenEndpointURI;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Setter(AccessLevel.PACKAGE)
    private String realmUrl;

    private KeycloakDeployment keycloakDeployment;
    private boolean checkTokenLocally;

    private String userAgent;

    @Override
    protected void doStart() throws Exception {
        super.doStart();

        log.info("Starting a Keycloak Adapter resource");

        checkTokenLocally = configuration().isValidateTokenLocally();
        InputStream configStream = new ByteArrayInputStream(configuration().getKeycloakConfiguration().getBytes(StandardCharsets.UTF_8));
        AdapterConfig adapterConfig = KeycloakDeploymentBuilder.loadAdapterConfig(configStream);
        keycloakDeployment = KeycloakDeploymentBuilder.build(adapterConfig);

        realmUrl = adapterConfig.getAuthServerUrl() + "/realms/" + adapterConfig.getRealm();

        URI introspectionUri = URI.create(realmUrl);

        int authorizationServerPort = introspectionUri.getPort() != -1
            ? introspectionUri.getPort()
            : (HTTPS_SCHEME.equals(introspectionUri.getScheme()) ? 443 : 80);
        String authorizationServerHost = introspectionUri.getHost();

        httpClientOptions = new HttpClientOptions().setDefaultPort(authorizationServerPort).setDefaultHost(authorizationServerHost);

        // Use SSL connection if authorization schema is set to HTTPS
        if (HTTPS_SCHEME.equalsIgnoreCase(introspectionUri.getScheme())) {
            boolean trustAll = configuration().isTrustAll();
            boolean verifyHost = configuration().isVerifyHost();
            httpClientOptions.setSsl(true).setVerifyHost(verifyHost).setTrustAll(trustAll);
            if (trustAll || !verifyHost) {
                log.warn(
                    "OAuth2 resource for {} is configured with trustAll={} and verifyHost={}: the authorization server certificate is not fully verified",
                    authorizationServerHost,
                    trustAll,
                    verifyHost
                );
            }
        }

        introspectionEndpointAuthorization =
            AUTHORIZATION_HEADER_BASIC_SCHEME +
            Base64.getEncoder().encodeToString(
                (adapterConfig.getResource() +
                    AUTHORIZATION_HEADER_VALUE_BASE64_SEPARATOR +
                    adapterConfig.getCredentials().get("secret")).getBytes()
            );

        // Prepare userinfo endpoint calls
        userInfoEndpointURI = introspectionUri.getPath() + KEYCLOAK_USERINFO_ENDPOINT;

        // Prepare introspection endpoint calls
        introspectionEndpointURI = introspectionUri.getPath() + KEYCLOAK_INTROSPECTION_ENDPOINT;

        // Prepare token exchange endpoint calls
        tokenEndpointURI = introspectionUri.getPath() + KEYCLOAK_TOKEN_ENDPOINT;
        userAgent = NodeUtils.userAgent(applicationContext.getBean(Node.class));
        vertx = applicationContext.getBean(Vertx.class);
    }

    @Override
    protected void doStop() throws Exception {
        super.doStop();
        httpClients
            .values()
            .forEach(httpClient -> {
                try {
                    httpClient.close();
                } catch (IllegalStateException ise) {
                    log.warn(ise.getMessage());
                }
            });
    }

    @Override
    public void introspect(String accessToken, Handler<OAuth2Response> responseHandler) {
        if (checkTokenLocally) {
            try {
                AccessToken token = AdapterTokenVerifier.verifyToken(accessToken, keycloakDeployment);
                // Not optimal
                ObjectNode tokenMetadata = JsonSerialization.createObjectNode(token);
                tokenMetadata.put("client_id", token.getIssuedFor());
                tokenMetadata.put("username", token.getPreferredUsername());
                responseHandler.handle(new OAuth2Response(true, MAPPER.writeValueAsString(tokenMetadata)));
            } catch (VerificationException ve) {
                log.error("Unable to verify access token", ve);
                responseHandler.handle(new OAuth2Response(false, "{\"error\": \"access_denied\"}"));
            } catch (IOException e) {
                log.error("Unable to transform access token", e);
            }
        } else {
            HttpClient httpClient = httpClients.computeIfAbsent(Thread.currentThread(), context ->
                vertx.createHttpClient(httpClientOptions)
            );

            log.debug("Introspect access token by requesting {}", introspectionEndpointURI);

            final RequestOptions reqOptions = new RequestOptions()
                .setMethod(HttpMethod.POST)
                .setURI(introspectionEndpointURI)
                .putHeader(HttpHeaders.USER_AGENT, userAgent)
                .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
                .putHeader(HttpHeaders.AUTHORIZATION, introspectionEndpointAuthorization)
                .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
                .putHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED);

            httpClient
                .request(reqOptions)
                .compose(request -> request.send("token=" + accessToken))
                .compose(response -> response.body().map(buffer -> new HttpResult(response.statusCode(), buffer.toString())))
                .onSuccess(result -> {
                    log.debug("Keycloak introspection endpoint returns a response with a {} status code", result.statusCode());
                    if (result.statusCode() == HttpStatusCode.OK_200) {
                        JsonNode introspectPayload = readPayload(result.body());
                        boolean active = introspectPayload != null && introspectPayload.path("active").asBoolean(false);
                        if (active) {
                            responseHandler.handle(new OAuth2Response(true, result.body()));
                        } else {
                            responseHandler.handle(new OAuth2Response(false, "{\"error\": \"access_denied\"}"));
                        }
                    } else {
                        responseHandler.handle(new OAuth2Response(false, result.body()));
                    }
                })
                .onFailure(throwable -> {
                    log.error("An error occurs while introspecting access token", throwable);
                    responseHandler.handle(new OAuth2Response(false, throwable.getMessage()));
                });
        }
    }

    @Override
    public void tokenExchange(TokenExchangeRequest tokenExchangeRequest, Handler<TokenExchangeResponse> responseHandler) {
        String validationError = validateTokenExchangeRequest(tokenExchangeRequest);
        if (validationError != null) {
            responseHandler.handle(new TokenExchangeResponse(new IllegalArgumentException(validationError)));
            return;
        }

        HttpClient httpClient = httpClients.computeIfAbsent(Thread.currentThread(), context -> vertx.createHttpClient(httpClientOptions));

        log.debug("Exchange token by requesting {}", tokenEndpointURI);

        final RequestOptions reqOptions = new RequestOptions()
            .setMethod(HttpMethod.POST)
            .setURI(tokenEndpointURI)
            .putHeader(HttpHeaders.USER_AGENT, userAgent)
            .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
            .putHeader(HttpHeaders.AUTHORIZATION, introspectionEndpointAuthorization)
            .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
            .putHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED);

        httpClient
            .request(reqOptions)
            .compose(request -> request.send(toFormBody(tokenExchangeRequest)))
            .compose(response -> response.body().map(buffer -> new HttpResult(response.statusCode(), buffer.toString())))
            .onSuccess(result -> {
                log.debug("Keycloak token endpoint returns a response with a {} status code", result.statusCode());
                if (result.statusCode() == HttpStatusCode.OK_200) {
                    handleTokenExchangeSuccess(result.body(), responseHandler);
                } else {
                    handleTokenExchangeError(result.statusCode(), result.body(), responseHandler);
                }
            })
            .onFailure(throwable -> {
                log.error("An error occurs while exchanging OAuth2 token", throwable);
                responseHandler.handle(new TokenExchangeResponse(throwable));
            });
    }

    /**
     * @return a message describing why the request cannot be performed, or {@code null} when it is valid.
     */
    private String validateTokenExchangeRequest(TokenExchangeRequest tokenExchangeRequest) {
        if (tokenExchangeRequest == null) {
            return "tokenExchangeRequest cannot be null";
        }
        if (tokenExchangeRequest.getSubjectToken() == null || tokenExchangeRequest.getSubjectToken().isBlank()) {
            return "subject_token is required";
        }
        if (tokenExchangeRequest.getSubjectTokenType() == null || tokenExchangeRequest.getSubjectTokenType().isBlank()) {
            return "subject_token_type is required";
        }
        return null;
    }

    private void handleTokenExchangeSuccess(String body, Handler<TokenExchangeResponse> responseHandler) {
        JsonNode payload = readPayload(body);
        if (payload == null) {
            responseHandler.handle(new TokenExchangeResponse(new OAuth2ResourceException("Unable to parse token exchange response")));
            return;
        }

        String accessToken = payload.path("access_token").asText(null);
        if (accessToken == null) {
            responseHandler.handle(
                new TokenExchangeResponse(new OAuth2ResourceException("Token exchange response does not contain an access_token"))
            );
            return;
        }

        TokenExchangeResponse.Builder responseBuilder = TokenExchangeResponse.builder(
            accessToken,
            payload.path("issued_token_type").asText(null),
            payload.path("token_type").asText(null)
        );

        if (payload.hasNonNull("expires_in")) {
            responseBuilder.expiresIn(payload.path("expires_in").asLong());
        }
        if (payload.hasNonNull("scope")) {
            responseBuilder.scope(payload.path("scope").asText());
        }
        if (payload.hasNonNull("refresh_token")) {
            responseBuilder.refreshToken(payload.path("refresh_token").asText());
        }

        responseHandler.handle(responseBuilder.build());
    }

    /**
     * Surfaces the OAuth error returned by Keycloak (RFC 6749 section 5.2, referenced by RFC 8693
     * section 2.2.2) instead of a generic failure, so a misconfigured exchange can be diagnosed from the
     * policy error without reading the gateway logs.
     */
    private void handleTokenExchangeError(int statusCode, String body, Handler<TokenExchangeResponse> responseHandler) {
        String detail = null;
        JsonNode payload = readPayload(body);
        if (payload != null) {
            String error = payload.path("error").asText(null);
            if (error != null) {
                String description = payload.path("error_description").asText(null);
                detail = description != null ? error + ": " + description : error;
            }
        }

        String message = detail != null
            ? "An error occurs while exchanging OAuth2 token (" + statusCode + " " + detail + ")"
            : "An error occurs while exchanging OAuth2 token (" + statusCode + ")";

        log.error("An error occurs while exchanging OAuth2 token. Request ends with status {}: {}", statusCode, detail);
        responseHandler.handle(new TokenExchangeResponse(new OAuth2ResourceException(message)));
    }

    private String toFormBody(TokenExchangeRequest tokenExchangeRequest) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", TOKEN_EXCHANGE_GRANT_TYPE);
        form.put("subject_token", tokenExchangeRequest.getSubjectToken());
        form.put("subject_token_type", tokenExchangeRequest.getSubjectTokenType());
        putIfPresent(form, "resource", tokenExchangeRequest.getResource());
        putIfPresent(form, "audience", tokenExchangeRequest.getAudience());
        putIfPresent(form, "scope", tokenExchangeRequest.getScope());
        putIfPresent(form, "requested_token_type", tokenExchangeRequest.getRequestedTokenType());
        putIfPresent(form, "actor_token", tokenExchangeRequest.getActorToken());
        putIfPresent(form, "actor_token_type", tokenExchangeRequest.getActorTokenType());

        return form
            .entrySet()
            .stream()
            .map(entry -> urlEncode(entry.getKey()) + "=" + urlEncode(entry.getValue()))
            .collect(Collectors.joining("&"));
    }

    private void putIfPresent(Map<String, String> form, String key, String value) {
        if (value != null && !value.isBlank()) {
            form.put(key, value);
        }
    }

    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @Override
    public void userInfo(String accessToken, Handler<UserInfoResponse> responseHandler) {
        HttpClient httpClient = httpClients.computeIfAbsent(Thread.currentThread(), context -> vertx.createHttpClient(httpClientOptions));

        log.debug("Get userinfo from {}", userInfoEndpointURI);

        final RequestOptions reqOptions = new RequestOptions()
            .setMethod(HttpMethod.GET)
            .setURI(userInfoEndpointURI)
            .putHeader(HttpHeaders.USER_AGENT, userAgent)
            .putHeader("X-Gravitee-Request-Id", UUID.toString(UUID.random()))
            .putHeader(HttpHeaders.AUTHORIZATION, AUTHORIZATION_HEADER_BEARER_SCHEME + accessToken)
            .putHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON);

        httpClient
            .request(reqOptions)
            .compose(HttpClientRequest::send)
            .compose(response -> response.body().map(buffer -> new HttpResult(response.statusCode(), buffer.toString())))
            .onSuccess(result -> {
                log.debug("Userinfo endpoint returns a response with a {} status code", result.statusCode());
                if (result.statusCode() == HttpStatusCode.OK_200) {
                    responseHandler.handle(new UserInfoResponse(true, result.body()));
                } else {
                    responseHandler.handle(new UserInfoResponse(false, result.body()));
                }
            })
            .onFailure(throwable -> {
                log.error("An error occurs while getting userinfo from access token", throwable);
                responseHandler.handle(new UserInfoResponse(false, throwable.getMessage()));
            });
    }

    private record HttpResult(int statusCode, String body) {}

    private JsonNode readPayload(String oauthPayload) {
        try {
            return MAPPER.readTree(oauthPayload);
        } catch (IOException ioe) {
            log.error("Unable to check required scope from introspection endpoint payload: {}", oauthPayload);
            return null;
        }
    }

    @Override
    public String getUserClaim() {
        return configuration().getUserClaim();
    }

    @Override
    public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
        this.applicationContext = applicationContext;
    }

    @Override
    public OAuth2ResourceMetadata getProtectedResourceMetadata(String protectedResourceUri, List<String> scopesSupported) {
        return new OAuth2ResourceMetadata(protectedResourceUri, List.of(realmUrl), scopesSupported);
    }
}

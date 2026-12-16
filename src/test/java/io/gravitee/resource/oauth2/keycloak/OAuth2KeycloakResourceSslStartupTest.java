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

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.lenient;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.junit.WireMockRule;
import io.gravitee.node.api.Node;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.oauth2.api.OAuth2Response;
import io.gravitee.resource.oauth2.keycloak.configuration.OAuth2KeycloakResourceConfiguration;
import io.vertx.core.Vertx;
import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;

/**
 * Starts the resource through doStart against an HTTPS server with a self-signed certificate, and checks which SSL
 * settings the introspection HTTP client really uses.
 */
@RunWith(MockitoJUnitRunner.class)
public class OAuth2KeycloakResourceSslStartupTest {

    private static final String INTROSPECTION_PATH = "/auth/realms/Gravitee/protocol/openid-connect/token/introspect";
    private static final String WARNING = "the authorization server certificate is not fully verified";
    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    @Rule
    public WireMockRule wiremock = new WireMockRule(wireMockConfig().dynamicPort().dynamicHttpsPort());

    @Mock
    private ApplicationContext applicationContext;

    @Mock
    private Node node;

    private ListAppender<ILoggingEvent> logs;
    private Vertx vertx;
    private OAuth2KeycloakResource resource;

    @Before
    public void before() {
        vertx = Vertx.vertx();
        lenient().when(applicationContext.getBean(Vertx.class)).thenReturn(vertx);
        lenient().when(applicationContext.getBean(Node.class)).thenReturn(node);
        wiremock.stubFor(post(urlPathEqualTo(INTROSPECTION_PATH)).willReturn(aResponse().withStatus(200).withBody("{\"active\":true}")));

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(OAuth2KeycloakResource.class)).addAppender(logs);
    }

    @After
    public void after() throws Exception {
        ((Logger) LoggerFactory.getLogger(OAuth2KeycloakResource.class)).detachAppender(logs);
        if (resource != null) {
            resource.doStop();
        }
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }

    @Test
    public void should_refuse_an_untrusted_server_without_ssl_settings() throws Exception {
        startOverHttps("");

        assertRefused();
    }

    @Test
    public void should_refuse_an_untrusted_certificate_when_only_host_verification_is_disabled() throws Exception {
        startOverHttps(",\"verifyHost\":false");

        assertRefused();
    }

    @Test
    public void should_refuse_a_hostname_mismatch_when_host_verification_is_enabled() throws Exception {
        start("https://127.0.0.1:" + wiremock.httpsPort(), ",\"trustAll\":true,\"verifyHost\":true");

        assertRefused();
    }

    @Test
    public void should_verify_the_hostname_when_host_verification_is_null() throws Exception {
        start("https://127.0.0.1:" + wiremock.httpsPort(), ",\"trustAll\":true,\"verifyHost\":null");

        assertRefused();
    }

    @Test
    public void should_reach_a_hostname_mismatch_when_host_verification_is_disabled() throws Exception {
        start("https://127.0.0.1:" + wiremock.httpsPort(), ssl(true, false));

        assertTrue(introspect().isSuccess());
        wiremock.verify(1, postRequestedFor(urlPathEqualTo(INTROSPECTION_PATH)));
    }

    @Test
    public void should_not_warn_without_ssl_settings() throws Exception {
        startOverHttps("");

        assertEquals(List.of(), warnings());
    }

    @Test
    public void should_reach_the_server_when_trust_all_is_enabled() throws Exception {
        startOverHttps(ssl(true, false));

        assertTrue(introspect().isSuccess());
    }

    @Test
    public void should_warn_when_trust_all_is_enabled_and_host_verification_disabled() throws Exception {
        assertWarns(true, false);
    }

    @Test
    public void should_warn_when_only_trust_all_is_enabled() throws Exception {
        assertWarns(true, true);
    }

    @Test
    public void should_warn_when_only_host_verification_is_disabled() throws Exception {
        assertWarns(false, false);
    }

    @Test
    public void should_not_warn_with_secure_settings() throws Exception {
        startOverHttps(ssl(false, true));

        assertEquals(List.of(), warnings());
    }

    @Test
    public void should_not_warn_for_an_http_server() throws Exception {
        start("http://localhost:" + wiremock.port(), ssl(true, false));

        assertEquals(List.of(), warnings());
    }

    private void assertRefused() throws Exception {
        assertFalse(introspect().isSuccess());
        wiremock.verify(0, postRequestedFor(urlPathEqualTo(INTROSPECTION_PATH)));
    }

    private void assertWarns(boolean trustAll, boolean verifyHost) throws Exception {
        startOverHttps(ssl(trustAll, verifyHost));

        List<String> warnings = warnings();
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0), warnings.get(0).contains("trustAll=" + trustAll + " and verifyHost=" + verifyHost));
    }

    private static String ssl(boolean trustAll, boolean verifyHost) {
        return ",\"trustAll\":" + trustAll + ",\"verifyHost\":" + verifyHost;
    }

    private void startOverHttps(String ssl) throws Exception {
        start("https://localhost:" + wiremock.httpsPort(), ssl);
    }

    private void start(String serverUrl, String ssl) throws Exception {
        String adapterConfiguration =
            "{\"realm\":\"Gravitee\",\"auth-server-url\":\"" +
            serverUrl +
            "/auth\",\"ssl-required\":\"all\",\"resource\":\"gravitee-gateway\",\"credentials\":{\"secret\":\"xxx\"},\"confidential-port\":0}";
        String configuration =
            "{\"keycloakConfiguration\":" + MAPPER.writeValueAsString(adapterConfiguration) + ",\"validateTokenLocally\":false" + ssl + "}";

        resource = new OAuth2KeycloakResource();
        resource.setApplicationContext(applicationContext);
        Field configurationField = AbstractConfigurableResource.class.getDeclaredField("configuration");
        configurationField.setAccessible(true);
        configurationField.set(resource, MAPPER.readValue(configuration, OAuth2KeycloakResourceConfiguration.class));
        resource.doStart();
    }

    private OAuth2Response introspect() throws Exception {
        CompletableFuture<OAuth2Response> response = new CompletableFuture<>();
        resource.introspect("a-token", response::complete);
        return response.get(10, TimeUnit.SECONDS);
    }

    private List<String> warnings() {
        return logs.list
            .stream()
            .filter(event -> event.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .filter(message -> message.contains(WARNING))
            .toList();
    }
}

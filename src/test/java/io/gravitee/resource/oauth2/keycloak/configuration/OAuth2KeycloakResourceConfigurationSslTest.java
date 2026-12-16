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
package io.gravitee.resource.oauth2.keycloak.configuration;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import org.junit.Test;

public class OAuth2KeycloakResourceConfigurationSslTest {

    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    @Test
    public void should_verify_certificates_and_hostname_when_ssl_settings_are_absent() throws Exception {
        OAuth2KeycloakResourceConfiguration configuration = MAPPER.readValue(
            "{\"keycloakConfiguration\":\"{}\",\"validateTokenLocally\":false}",
            OAuth2KeycloakResourceConfiguration.class
        );

        assertFalse(configuration.isTrustAll());
        assertTrue(configuration.isVerifyHost());
    }

    @Test
    public void should_verify_certificates_and_hostname_when_ssl_settings_are_null() throws Exception {
        OAuth2KeycloakResourceConfiguration configuration = MAPPER.readValue(
            "{\"keycloakConfiguration\":\"{}\",\"trustAll\":null,\"verifyHost\":null}",
            OAuth2KeycloakResourceConfiguration.class
        );

        assertFalse(configuration.isTrustAll());
        assertTrue(configuration.isVerifyHost());
    }

    @Test
    public void should_keep_explicit_trust_all_and_disabled_host_verification() throws Exception {
        OAuth2KeycloakResourceConfiguration configuration = MAPPER.readValue(
            "{\"keycloakConfiguration\":\"{}\",\"trustAll\":true,\"verifyHost\":false}",
            OAuth2KeycloakResourceConfiguration.class
        );

        assertTrue(configuration.isTrustAll());
        assertFalse(configuration.isVerifyHost());
    }

    @Test
    public void should_default_to_certificate_and_host_verification_in_the_schema_form() throws Exception {
        try (InputStream schema = getClass().getResourceAsStream("/schemas/schema-form.json")) {
            JsonNode properties = MAPPER.readTree(schema).get("properties");

            assertFalse(properties.get("trustAll").get("default").asBoolean());
            assertTrue(properties.get("verifyHost").get("default").asBoolean());
        }
    }
}

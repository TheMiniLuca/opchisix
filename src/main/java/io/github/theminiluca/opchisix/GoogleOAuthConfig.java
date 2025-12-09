package io.github.theminiluca.opchisix;

import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

@Configuration
public class GoogleOAuthConfig {

    private static final String DEFAULT_SECRET_PATH = "secret/google-oauth.json";

    @Bean
    public ClientRegistrationRepository clientRegistrationRepository() throws IOException {
        Gson gson = new Gson();
        GoogleSecret secret = loadSecret(gson);

        ClientRegistration google = CommonOAuth2Provider.GOOGLE.getBuilder("google")
                .clientId(secret.clientId())
                .clientSecret(secret.clientSecret())
                .scope("openid", "profile", "email")
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .build();

        return new InMemoryClientRegistrationRepository(google);
    }

    @Bean
    public OAuth2AuthorizedClientService authorizedClientService(ClientRegistrationRepository repo) {
        return new InMemoryOAuth2AuthorizedClientService(repo);
    }

    private GoogleSecret loadSecret(Gson gson) throws IOException {
        Path path = Path.of(DEFAULT_SECRET_PATH);
        if (!Files.exists(path)) {
            throw new IOException("Google OAuth secret file not found at " + path.toAbsolutePath());
        }
        try (var reader = Files.newBufferedReader(path)) {
            GoogleSecret secret = gson.fromJson(reader, GoogleSecret.class);
            if (secret == null) {
                throw new IllegalArgumentException("Failed to parse Google OAuth secret JSON");
            }
            return secret;
        }
    }

    /**
     * Minimal mapping for Google OAuth client secret JSON (web section).
     */
    private record GoogleSecret(Web web) {
        String clientId() {
            return Optional.ofNullable(web).map(Web::clientId)
                    .orElseThrow(() -> new IllegalArgumentException("client_id missing in secret JSON"));
        }

        String clientSecret() {
            return Optional.ofNullable(web).map(Web::clientSecret)
                    .orElseThrow(() -> new IllegalArgumentException("client_secret missing in secret JSON"));
        }

        private record Web(
                @SerializedName("client_id") String clientId,
                @SerializedName("client_secret") String clientSecret
        ) {
        }
    }
}


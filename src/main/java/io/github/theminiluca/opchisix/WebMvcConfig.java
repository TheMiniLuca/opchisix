package io.github.theminiluca.opchisix;

import io.github.theminiluca.opchisix.web.GameTagInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final GameTagInterceptor gameTagInterceptor;

    public WebMvcConfig(GameTagInterceptor gameTagInterceptor) {
        this.gameTagInterceptor = gameTagInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(gameTagInterceptor)
                .addPathPatterns("/**") // Apply to all paths
                .excludePathPatterns(
                        "/setup", // Allow setup page
                        "/login", "/login.html", "/login/**", "/oauth2/**", // Allow login
                        "/signup", "/signup.html", "/verify", // Allow signup
                        "/css/**", "/js/**", "/images/**", "/static/**", "/webjars/**", "/error", // Allow static resources
                        "/logout"
                );
    }
}

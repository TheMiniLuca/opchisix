package io.github.theminiluca.opchisix;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        // Serve static login page while keeping URL as /login
        registry.addViewController("/login").setViewName("forward:/login.html");
    }
}


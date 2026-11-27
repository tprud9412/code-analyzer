package com.ex.gw;

@Configuration
public class RouteConfig {
    @Bean
    public RouteLocator routes(RouteLocatorBuilder builder) {
        return builder.routes()
            .route("inventory", r -> r.path("/api/inv/**")
                .filters(f -> f.stripPrefix(2))
                .uri("lb://inventory-api"))
            .route("ghost", r -> r.path("/api/ghost/**")
                .uri("lb://ghost-service"))
            .build();
    }
}

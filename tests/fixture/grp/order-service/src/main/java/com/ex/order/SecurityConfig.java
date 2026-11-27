package com.ex.order;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a
            .requestMatchers("/orders/public/**").permitAll()
            .anyRequest().authenticated());
        return http.build();
    }
}

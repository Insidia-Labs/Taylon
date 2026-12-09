class SecurityConfig {
    Object chain(HttpSecurity http) throws Exception {
        return http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**")).build();
    }
}

class SecurityConfig {
    Object legacy(HttpSecurity http) throws Exception {
        return http.csrf().disable().build(); // expect: java/csrf-disabled
    }

    Object lambda(HttpSecurity http) throws Exception {
        return http.csrf(csrf -> csrf.disable()).build(); // expect: java/csrf-disabled
    }
}

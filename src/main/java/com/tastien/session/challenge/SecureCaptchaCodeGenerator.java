package com.tastien.session.challenge;

import java.security.SecureRandom;

final class SecureCaptchaCodeGenerator {

    static final String ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecureCaptchaCodeGenerator() {}

    static String generate() {
        var code = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            code.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return code.toString();
    }
}

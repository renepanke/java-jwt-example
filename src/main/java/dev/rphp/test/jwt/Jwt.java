package dev.rphp.test.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Date;
import java.util.Map;

public class Jwt {

    public static String generate(String key, Map<String, Object> customClaims) {
        SecretKey secretKey = Keys.hmacShaKeyFor(key.getBytes(StandardCharsets.UTF_8));
        Date issuedAtTimestamp = new Date();
        Date expirationTimestamp = new Date(issuedAtTimestamp.toInstant().plus(Duration.ofHours(1L)).toEpochMilli());
        return Jwts.builder()
                .subject("kekl")
                .claims(customClaims)
                .issuedAt(issuedAtTimestamp)
                .expiration(expirationTimestamp)
                .issuer("rofl")
                .signWith(secretKey)
                .compact();
    }

    public static boolean isValid(String key, String jwt) {
        SecretKey secretKey = Keys.hmacShaKeyFor(key.getBytes(StandardCharsets.UTF_8));

        try {

            Claims claims = Jwts.parser()
                    .verifyWith(secretKey)
                    .requireIssuer("rofl")
                    .build()
                    .parseSignedClaims(jwt)
                    .getPayload();
            claims.forEach((k, v) -> System.out.println(k + " : " + v));
        } catch (Exception e) {
            System.err.println(e.getMessage());
            return false;
        }
        return true;
    }
}

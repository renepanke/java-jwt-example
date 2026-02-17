package dev.rphp.test.jwt;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Map;

public class Main {
    public static void main(String[] args) throws InvalidAlgorithmParameterException, NoSuchPaddingException, IllegalBlockSizeException, NoSuchAlgorithmException, BadPaddingException, InvalidKeyException {
        String key = "01234567890123456789012345678901";
        String encrypted = Aes.encrypt("Hi Kids", key);
        String decrypted = Aes.decrypt(encrypted, key);
        System.out.println(decrypted);

        String jwt = Jwt.generate(key, Map.of("kek", "w", "rofl", "copter"));
        System.out.println(jwt);
        System.out.println(Jwt.isValid(key, jwt));
        System.out.println(Jwt.isValid(key, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJrZWtsIiwiaWF0IjoxNzYwODI4MzY4LCJleHAiOjE3NjA4MzE5NjgsImlzcyI6InJvZmwifQ.zCqFWml6tr3AWrin0zjU_C1YyUtT994wOg4CrRQoX96"));
    }
}

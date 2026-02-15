<?php

class EncryptionHelper {
    // We use AES-256-CBC as per trainer requirement
    private static $cipher = "AES-256-CBC"; 

    /**
     * Encrypts plain text into a Base64 string containing IV + Cipher 
     */
    public static function encrypt($plainText) {
        if (empty($plainText)) return $plainText;
        
        // Load the 32-byte secret key from .env 
        $key = hex2bin($_ENV['ENCRYPTION_KEY']); 
        
        // Generate random 16-byte IV for pattern protection
        $ivLength = openssl_cipher_iv_length(self::$cipher);
        $iv = random_bytes($ivLength);

        // Encrypt the plain text using AES-256-CBC
        $encrypted = openssl_encrypt($plainText, self::$cipher, $key, 0, $iv);

        // Combine IV + Cipher and Base64 encode for safe DB storage 
        return base64_encode($iv . $encrypted);
    }

    /**
     * Decrypts the Base64 string back to original plain text 
     */
    public static function decrypt($encryptedData) {
        if (empty($encryptedData)) return $encryptedData;

        // Symmetric encryption: Must use the same 32-byte key 
        $key = hex2bin($_ENV['ENCRYPTION_KEY']); 
        
        // Step 1: Base64 Decode to get binary IV + Cipher 
        $data = base64_decode($encryptedData, true);
        if ($data === false) return $encryptedData;

        // Step 2: Extract the 16-byte IV (First 16 bytes) 
        $ivLength = openssl_cipher_iv_length(self::$cipher);
        if (strlen($data) < $ivLength) return $encryptedData;

        $iv = substr($data, 0, $ivLength);
        
        // Step 3: Extract the Cipher text (Remaining bytes) 
        $cipherText = substr($data, $ivLength);

        // Step 4: Decrypt using extracted IV and Same Key
        $decrypted = @openssl_decrypt($cipherText, self::$cipher, $key, 0, $iv);

        // Return original plain text 
        return ($decrypted === false) ? $encryptedData : $decrypted;
    }

    /**
     * NEW: Industry Standard Blind Index (HMAC-SHA256)
     * Used for searching and duplicate checks without decryption
     */
    public static function generateHash($data) {
        if (empty($data)) return null;

        // Normalize data (remove spaces and lowercase) for consistent hashing
        $normalized = strtolower(trim($data));

        // Use HMAC with SHA256 and a secret key from .env
        // This ensures the hash is deterministic but secure
        return hash_hmac('sha256', $normalized, $_ENV['HASH_SECRET']);
    }
}
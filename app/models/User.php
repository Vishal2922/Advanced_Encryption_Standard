<?php

class User {
    private $conn;
    private $table_name = "users";
    private $token_table = "refresh_tokens"; 

    // User profile properties
    public $id;
    public $name;
    public $email;
    public $password;

    public function __construct($db) {
        $this->conn = $db;
    }

    /**
     * 1. Check if Email Exists (Login Logic)
     * Uses Blind Index (email_hash) for secure searching.
     */
    public function emailExists() {
        // Blind index generation for the provided email
        $emailHash = EncryptionHelper::generateHash($this->email);

        $query = "SELECT id, password, name FROM " . $this->table_name . " WHERE email_hash = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->execute([$emailHash]);

        if ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $this->id = $row['id'];
            $this->password = $row['password']; 
            
            // Name-ai decrypt panni model property-la set pannuvom
            if (!empty($row['name'])) {
                $this->name = EncryptionHelper::decrypt($row['name']);
            }
            return true;
        }
        return false;
    }

    /**
     * 2. Create New User with AES Encryption
     */
    public function create() {
        $query = "INSERT INTO " . $this->table_name . " 
                  SET name = :name, email = :email, email_hash = :email_hash, password = :password";
        
        $stmt = $this->conn->prepare($query);

        // AES Encryption for PII fields
        $encryptedName = EncryptionHelper::encrypt($this->name);
        $encryptedEmail = EncryptionHelper::encrypt($this->email);
        
        // Blind Index for the email field
        $emailHash = EncryptionHelper::generateHash($this->email);

        $stmt->bindParam(':name', $encryptedName);
        $stmt->bindParam(':email', $encryptedEmail);
        $stmt->bindParam(':email_hash', $emailHash);
        $stmt->bindParam(':password', $this->password);

        return $stmt->execute();
    }

    /**
     * 3. Hash and Store Refresh Token with Security Context
     */
    public function updateRefreshToken($userId, $plainToken, $ip, $ua_hash) {
        // Step A: Security cleanup
        $deleteQuery = "DELETE FROM " . $this->token_table . " WHERE user_id = ?";
        $this->conn->prepare($deleteQuery)->execute([$userId]);

        // Step B: Hash the refresh token
        $tokenHash = password_hash($plainToken, PASSWORD_BCRYPT);
        
        // Step C: Calculate Expiry
        $expiryDate = date('Y-m-d H:i:s', time() + (int)$_ENV['JWT_REFRESH_EXPIRY']);
        
        // Step D: Store context for Soft IP Validation
        $query = "INSERT INTO " . $this->token_table . " 
                  (user_id, token_hash, initial_ip, user_agent_hash, expires_at) 
                  VALUES (:user_id, :token_hash, :initial_ip, :ua_hash, :expires_at)";
        
        $stmt = $this->conn->prepare($query);
        $stmt->bindParam(':user_id', $userId);
        $stmt->bindParam(':token_hash', $tokenHash);
        $stmt->bindParam(':initial_ip', $ip);
        $stmt->bindParam(':ua_hash', $ua_hash);
        $stmt->bindParam(':expires_at', $expiryDate);
        
        return $stmt->execute();
    }

    /**
     * 4. Validate Token with Security Context
     */
    public function validateRefreshToken($userId, $plainToken) {
        $query = "SELECT token_hash, initial_ip, user_agent_hash FROM " . $this->token_table . " 
                  WHERE user_id = :user_id AND expires_at > NOW() LIMIT 1";
        
        $stmt = $this->conn->prepare($query);
        $stmt->execute([':user_id' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($row && password_verify($plainToken, $row['token_hash'])) {
            // Success: Retrieve user context (Decrypting email for sync)
            $userQuery = "SELECT id, email FROM " . $this->table_name . " WHERE id = ?";
            $userStmt = $this->conn->prepare($userQuery);
            $userStmt->execute([$userId]);
            $userData = $userStmt->fetch(PDO::FETCH_ASSOC);

            if ($userData) {
                // Decrypting the email to return to the controller for payload sync
                $userData['email'] = EncryptionHelper::decrypt($userData['email']);
                
                return [
                    'user' => $userData,
                    'initial_ip' => $row['initial_ip'],
                    'user_agent_hash' => $row['user_agent_hash']
                ];
            }
        }
        return false;
    }

    /**
     * 5. Clear Token (Logout)
     */
    public function clearRefreshToken($userId) {
        $query = "DELETE FROM " . $this->token_table . " WHERE user_id = ?";
        $stmt = $this->conn->prepare($query);
        return $stmt->execute([$userId]);
    }
}
<?php
class AuthController
{
    private $db;

    public function __construct()
    {
        $database = new Database();
        $this->db = $database->getConnection();
    }

    /**
     * 1. REGISTER: Industry standard validation with @gmail.com restriction.
     * Uses Internal AES Encryption via User Model.
     */
    public function register()
    {
        $data = $_POST['body'] ?? json_decode(file_get_contents("php://input"), true);

        if (empty($data['name']) || empty($data['email']) || empty($data['password'])) {
            Response::json(400, "Name, Email and Password are required");
        }

        // Email Format & Gmail Domain Check
        if (!filter_var($data['email'], FILTER_VALIDATE_EMAIL) || !str_ends_with($data['email'], '@gmail.com')) {
            Response::json(400, "Invalid email. Only @gmail.com addresses are accepted.");
        }

        // Strong Password Regex
        $passwordRegex = '/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/';
        if (!preg_match($passwordRegex, $data['password'])) {
            Response::json(400, "Password weak! Must be >= 8 chars with uppercase, lowercase, number, and special char.");
        }

        $user = new User($this->db);
        $user->name = $data['name'];
        $user->email = $data['email'];

        // Model internally checks via email_hash (Blind Index)
        if ($user->emailExists()) {
            Response::json(400, "Email already exists");
        }

        // Standard Hashing for password
        $user->password = password_hash($data['password'], PASSWORD_DEFAULT);

        // Model internally encrypts Name and Email before INSERT trgiggers to model
        if ($user->create()) {
            Response::json(201, "User registered successfully with encrypted PII.");
        } else {
            Response::json(500, "Unable to register user due to a system error");
        }
    }

    /**
     * 2. LOGIN: Captures Security Context (IP & User-Agent)
     */
    public function login()
    {
        $data = $_POST['body'] ?? json_decode(file_get_contents("php://input"), true);

        if (empty($data['email']) || empty($data['password'])) {
            Response::json(400, "Email and Password are required");
        }

        $user = new User($this->db);
        $user->email = $data['email'];

        // emailExists() now finds the user via email_hash
        if ($user->emailExists()) {
            if (password_verify($data['password'], $user->password)) {

                $payload = [
                    "user_id" => $user->id,
                    "email" => $user->email // This is the plain email used for JWT payload
                ];

                $accessToken = JWT::generateAccessToken($payload);
                $refreshToken = JWT::generateRefreshToken($payload);

                // SECURITY CONTEXT: For Soft IP Validation
                $current_ip = $_SERVER['REMOTE_ADDR'];
                $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
                $ua_hash = hash('sha256', $user_agent);

                // CSRF Token Generation
                if (session_status() === PHP_SESSION_NONE) {
                    session_start();
                }
                $csrfToken = bin2hex(random_bytes(32));
                $_SESSION['csrf_token'] = $csrfToken;

                // DB UPDATE: Store security context in refresh_tokens table
                if (!$user->updateRefreshToken($user->id, $refreshToken, $current_ip, $ua_hash)) {
                    Response::json(500, "Error saving session context.");
                }

                setcookie('refresh_token', $refreshToken, [
                    'expires' => time() + (int)$_ENV['JWT_REFRESH_EXPIRY'],
                    'path' => '/',
                    'httponly' => true,
                    'samesite' => 'Strict'
                ]);

                Response::json(200, [
                    "message" => "Login successful",
                    "access_token" => $accessToken,
                    "csrf_token" => $csrfToken,
                    "access_token_expiry" => (int)$_ENV['JWT_ACCESS_EXPIRY'] . " seconds",
                    "refresh_token_validity" => "Session active for 1 day",
                    "security_info" => ["logged_in_from" => $current_ip]
                ]);
            } else {
                Response::json(401, "Invalid password");
            }
        } else {
            Response::json(404, "User not found");
        }
    }

    /**
     * 3. TOKEN REFRESH: Implements Soft IP Validation & Risk Scoring
     */
    public function refresh()
    {
        $headers = getallheaders();
        $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? null;
        $currentAccessToken = null;

        if ($authHeader && preg_match('/Bearer\s(\S+)/', $authHeader, $matches)) {
            $currentAccessToken = $matches[1];
        }

        if (!$currentAccessToken) {
            Response::json(401, "Original Access Token is required.");
            exit();
        }

        if (JWT::verify($currentAccessToken)) {
            Response::json(403, "Access token is still valid. Manual refresh is forbidden.");
            exit();
        }

        $refreshToken = $_COOKIE['refresh_token'] ?? null;
        if (!$refreshToken) {
            Response::json(401, "Refresh token cookie is missing.");
            exit();
        }

        $tokenPayload = JWT::getPayload($currentAccessToken);
        if (!$tokenPayload) {
            Response::json(401, "Invalid access token structure.");
            exit();
        }

        $userId = (int)$tokenPayload['user_id'];
        $userModel = new User($this->db);

        // SOFT IP VALIDATION LOGIC
        $session = $userModel->validateRefreshToken($userId, $refreshToken);

        if ($session) {
            $riskScore = 0;
            $current_ip = $_SERVER['REMOTE_ADDR'];
            $current_ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            $current_ua_hash = hash('sha256', $current_ua);

            // A. IP Check (Risk +2)
            if ($session['initial_ip'] !== $current_ip) {
                $riskScore += 2;
                error_log("Suspicious IP change for User $userId: " . $session['initial_ip'] . " -> $current_ip");
            }

            // B. User-Agent Check (Risk +4)
            if ($session['user_agent_hash'] !== $current_ua_hash) {
                $riskScore += 4;
            }

            // C. Final Risk Action (Block if score >= 5)
            if ($riskScore >= 5) {
                $userModel->clearRefreshToken($userId);
                setcookie('refresh_token', '', time() - 3600, '/');
                Response::json(403, "Security Alert: Environment changed significantly. Please login again.");
                exit();
            }

            $user = $session['user']; // Decrypted email is returned here from Model
            if ((int)$user['id'] !== (int)$tokenPayload['user_id'] || $user['email'] !== $tokenPayload['email']) {
                Response::json(403, "Security Alert: Access token payload mismatch.");
                exit();
            }

            // Token Rotation
            $newAccess = JWT::generateAccessToken(["user_id" => $user['id'], "email" => $user['email']]);
            $newRefresh = JWT::generateRefreshToken(["user_id" => $user['id'], "email" => $user['email']]);

            // Update DB with NEW context during rotation
            $userModel->updateRefreshToken($user['id'], $newRefresh, $current_ip, $current_ua_hash);

            setcookie('refresh_token', $newRefresh, [
                'expires' => time() + (int)$_ENV['JWT_REFRESH_EXPIRY'],
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Strict'
            ]);

            Response::json(200, [
                "access_token" => $newAccess,
                "expires_in" => (int)$_ENV['JWT_ACCESS_EXPIRY']
            ]);
        } else {
            Response::json(401, "Invalid or expired session. Please login again.");
        }
    }

    /**
     * 4. LOGOUT
     */
    public function logout()
    {
        // 1. Clear Refresh Token in DB
        $userId = AuthMiddleware::$currentUserId;
        if ($userId) {
            $user = new User($this->db);
            $user->clearRefreshToken($userId);
        }

        // 2. Clear refresh_token Cookie
        setcookie('refresh_token', '', [
            'expires' => time() - 3600,
            'path' => '/',
            'httponly' => true,
            'samesite' => 'Strict'
        ]);

        // 3. FIX: Clear PHP Session & PHPSESSID
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();     //destroy all session variables
            session_destroy();
        }

        // PHPSESSID destroy
        setcookie('PHPSESSID', '', time() - 3600, '/');

        Response::json(200, ["message" => "Logged out successfully. All sessions cleared."]);
    }
}

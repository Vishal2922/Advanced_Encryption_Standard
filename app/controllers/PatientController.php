<?php

class PatientController
{
    private $db;
    private $patient;

    public function __construct()
    {
        $database = new Database();
        $this->db = $database->getConnection();
        $this->patient = new Patient($this->db);
    }

    /**
     * Industry Standard Validation & Duplicate Check
     */
    private function validateAndCheckDuplicates($data, $currentId = null)
    {
        $auth_email = AuthMiddleware::$currentUserEmail;
        $email_to_validate = $data['user_email'] ?? $auth_email;

        if (!filter_var($email_to_validate, FILTER_VALIDATE_EMAIL)) {
            Response::json(400, "Invalid email format. Registration blocked.");
            exit();
        }

        if (isset($data['age'])) {
            $age = $data['age'];
            if ($age === null || !is_numeric($age) || $age < 0 || $age > 120) {
                Response::json(400, "Invalid age. Age must be a number between 0 and 120.");
                exit();
            }
        }

        if (isset($data['gender'])) {
            $validGenders = ['Male', 'Female', 'Other', 'male', 'female', 'other'];
            if (!in_array($data['gender'], $validGenders)) {
                Response::json(400, "Invalid gender. Must be 'Male', 'Female', or 'Other'.");
                exit();
            }
        }

        if (isset($data['phone'])) {
            if (!preg_match('/^[0-9]{10}$/', $data['phone'])) {
                Response::json(400, "Invalid phone number. Must be exactly 10 digits.");
                exit();
            }

            $phoneHash = EncryptionHelper::generateHash($data['phone']);
            $query = "SELECT id FROM patients WHERE phone_hash = :hash AND id != :id LIMIT 1";
            $stmt = $this->db->prepare($query);
            $stmt->execute([':hash' => $phoneHash, ':id' => $currentId ?? 0]);

            if ($stmt->fetch()) {
                Response::json(400, "Duplicate Error: Phone number already exists.");
                exit();
            }
        }

        $emailHash = EncryptionHelper::generateHash($auth_email);
        $query = "SELECT id FROM patients WHERE email_hash = :hash AND id != :id LIMIT 1";
        $stmt = $this->db->prepare($query);
        $stmt->execute([':hash' => $emailHash, ':id' => $currentId ?? 0]);

        if ($stmt->fetch()) {
            Response::json(400, "Duplicate Error: You have already registered a patient profile.");
            exit();
        }
    }

    /**
     * Encrypts PII fields for HIPAA-compliant storage------------------------------------------------------------------
     */
    private function encryptPayload(&$data)
    {
        if (!empty($data['name'])) {
            $data['name']     = EncryptionHelper::encrypt($data['name']);
        }
        if (!empty($data['age'])) {
            $data['age']      = EncryptionHelper::encrypt($data['age']);
        }
        if (!empty($data['gender'])) {
            $data['gender']   = EncryptionHelper::encrypt($data['gender']);
        }
        if (!empty($data['phone'])) {
            $data['phone']    = EncryptionHelper::encrypt($data['phone']);
        }
        if (!empty($data['address'])) {
            $data['address']  = EncryptionHelper::encrypt($data['address']);
        }
        if (!empty($data['user_email'])) {
            $data['user_email'] = EncryptionHelper::encrypt($data['user_email']);
        }
    }

    /**
     * POST /api/patients
     */
    public function store()
    {
        $data = json_decode(file_get_contents("php://input"), true);
        $user_id = AuthMiddleware::$currentUserId;
        $user_email = AuthMiddleware::$currentUserEmail;

        $this->validateAndCheckDuplicates($data);

        $data['user_id'] = $user_id;
        $data['user_email'] = $user_email;
        $data['phone_hash'] = EncryptionHelper::generateHash($data['phone']);
        $data['email_hash'] = EncryptionHelper::generateHash($user_email);

        $this->encryptPayload($data); // Encrypt all PII fields before storage

        try {
            if ($this->patient->create($data)) {
                Response::json(201, "Patient record secured and linked to User ID: $user_id.");
            }
        } catch (PDOException $e) {
            $this->handleDBError($e, "PII Storage");
        }
    }

    /**
     * GET /api/patients/{id}
     * FIXED: Added the missing 'show' method required by the Router.
     */
    public function show($id = null)
    {
        if (empty($id)) {
            Response::json(400, "Patient ID is required.");
            exit();
        }

        $auth_email = AuthMiddleware::$currentUserEmail;

        // Using the updated 'read' method from Patient Model
        $patientData = $this->patient->read($id, $auth_email);

        if ($patientData) {
            Response::json(200, [
                "message" => "Patient record retrieved.",
                "data" => $patientData
            ]);
        } else {
            Response::json(404, "Patient record not found or unauthorized access.");
        }
    }

    /**
     * PUT /api/patients/{id}
     */
    public function update($id = null)
    {
        if (empty($id)) {
            Response::json(400, "Update Error: Patient ID is required.");
            exit();
        }

        $data = json_decode(file_get_contents("php://input"), true);
        $auth_email = AuthMiddleware::$currentUserEmail;

        $existing = $this->patient->readOnePublic($id);
        if (!$existing || $existing['user_email'] !== $auth_email) {
            Response::json(403, "Unauthorized access to patient record.");
            exit();
        }

        $this->validateAndCheckDuplicates($data, $id);

        if (isset($data['phone'])) {
            $data['phone_hash'] = EncryptionHelper::generateHash($data['phone']);
        }
        $data['email_hash'] = EncryptionHelper::generateHash($auth_email);
        $data['user_email'] = $auth_email;

        $this->encryptPayload($data); // Encrypt all PII fields before update

        try {
            if ($this->patient->update($id, $auth_email, $data)) {
                Response::json(200, "Full record updated and encrypted.");
            }
        } catch (PDOException $e) {
            $this->handleDBError($e, "PII Update");
        }
    }

    /**
     * PATCH /api/patients/{id}
     */
    public function patch($id = null)
    {
        if (empty($id)) {
            Response::json(400, "Patient ID is required.");
            exit();
        }

        $data = json_decode(file_get_contents("php://input"), true);
        $auth_email = AuthMiddleware::$currentUserEmail;

        $existing = $this->patient->readOnePublic($id);
        if (!$existing || $existing['user_email'] !== $auth_email) {
            Response::json(403, "Unauthorized access.");
            exit();
        }

        $this->validateAndCheckDuplicates($data, $id);

        if (isset($data['phone'])) {
            $data['phone_hash'] = EncryptionHelper::generateHash($data['phone']);
        }

        $data['email_hash'] = EncryptionHelper::generateHash($auth_email);
        $data['user_email'] = $auth_email;

        $this->encryptPayload($data); // Encrypt only the fields being updated for partial update

        try {
            if ($this->patient->partialUpdate($id, $auth_email, $data)) {
                Response::json(200, "Field updated without data loss.");
            }
        } catch (PDOException $e) {
            $this->handleDBError($e, "Partial Update");
        }
    }

    /**
     * GET /api/patients
     */
    public function index()
    {
        $user_email = AuthMiddleware::$currentUserEmail;
        $patients = $this->patient->readAll();

        Response::json(200, [
            "system_info" => [
                "request_by" => $user_email,
                "total_records" => count($patients),
                "server_time" => date("Y-m-d H:i:s")
            ],
            "patient_records" => $patients
        ]);
    }

    private function handleDBError($e, $label)
    {
        if ($e->getCode() == 23000) {
            Response::json(400, "Data Integrity Error: Duplicate or Invalid Reference.");
        } else {
            Response::json(500, "System Error: " . $e->getMessage());
        }
        exit();
    }
}

<?php

class Patient
{
    private $conn;
    private $table_name = "patients";

    public function __construct($db)
    {
        $this->conn = $db;
    }

    /**
     * Helper to decrypt row data, Apply Masking & Remove Sensitive Hashes
     */
    private function decryptRow($row, $isMasked = false)
    {
        if (!$row) return $row;

        // 1. Decrypt AES Fields
        $encryptedFields = ['name', 'age', 'gender', 'phone', 'address', 'user_email'];

        foreach ($encryptedFields as $field) {
            if (!empty($row[$field])) {
                $row[$field] = EncryptionHelper::decrypt($row[$field]);
            }
        }

        // 2. APPLY DATA MASKING (For Privacy)
        if ($isMasked) {
            if (!empty($row['phone']) && strlen($row['phone']) >= 4) {
                $row['phone'] = '******' . substr($row['phone'], -4);
            }

            if (!empty($row['user_email'])) {
                $parts = explode('@', $row['user_email']);
                $row['user_email'] = substr($parts[0], 0, 1) . '****@' . $parts[1];
            }
            
            if (!empty($row['name'])) {
                $row['name'] = substr($row['name'], 0, 1) . str_repeat('*', strlen($row['name']) - 1);
            }
        }

        // 3. REMOVE HASHES: Not needed in API responses
        unset($row['email_hash']);
        unset($row['phone_hash']);
        unset($row['password_hash']); 

        return $row;
    }

    /**
     * Dynamic Partial Update (PATCH)
     */
    public function partialUpdate($id, $auth_email, $data)
    {
        $fields = "";
        $params = [':id' => $id];

        $auth_email_hash = EncryptionHelper::generateHash($auth_email);
        $params[':auth_email_hash'] = $auth_email_hash;

        if (isset($data['name'])) {
            $fields .= "name = :name, ";
            $params[':name'] = $data['name'];
        }
        if (isset($data['age'])) {
            $fields .= "age = :age, ";
            $params[':age'] = $data['age'];
        }
        if (isset($data['gender'])) {
            $fields .= "gender = :gender, ";
            $params[':gender'] = $data['gender'];
        }
        if (isset($data['phone'])) {
            $fields .= "phone = :phone, phone_hash = :phone_hash, ";
            $params[':phone'] = $data['phone'];
            $params[':phone_hash'] = $data['phone_hash'];
        }
        if (isset($data['address'])) {
            $fields .= "address = :address, ";
            $params[':address'] = $data['address'];
        }
        if (isset($data['user_email'])) {
            $fields .= "user_email = :user_email, email_hash = :email_hash, ";
            $params[':user_email'] = $data['user_email'];
            $params[':email_hash'] = $data['email_hash'];
        }

        if (empty($fields)) return false;

        $fields = rtrim($fields, ", ");

        $query = "UPDATE " . $this->table_name . " 
                  SET $fields, updated_at = CURRENT_TIMESTAMP 
                  WHERE id = :id AND email_hash = :auth_email_hash";

        $stmt = $this->conn->prepare($query);
        return $stmt->execute($params);
    }

    /**
     * Create Patient
     */
    public function create($data)
    {
        $query = "INSERT INTO " . $this->table_name . " 
              SET user_id=:user_id, name=:name, age=:age, gender=:gender, 
                  phone=:phone, address=:address, user_email=:user_email, 
                  phone_hash=:phone_hash, email_hash=:email_hash";

        $stmt = $this->conn->prepare($query);

        $stmt->bindParam(":user_id", $data['user_id']);
        $stmt->bindParam(":name", $data['name']);
        $stmt->bindParam(":age", $data['age']);
        $stmt->bindParam(":gender", $data['gender']);
        $stmt->bindParam(":phone", $data['phone']);
        $stmt->bindParam(":address", $data['address']);
        $stmt->bindParam(":user_email", $data['user_email']);
        $stmt->bindParam(":phone_hash", $data['phone_hash']);
        $stmt->bindParam(":email_hash", $data['email_hash']);

        return $stmt->execute();
    }

    /**
     * Full Update (PUT)
     */
    public function update($id, $auth_email, $data, $bypassEmail = false)
    {
        $query = "UPDATE " . $this->table_name . " 
                  SET name = :name, age = :age, gender = :gender, 
                      phone = :phone, address = :address, 
                      phone_hash = :phone_hash, email_hash = :email_hash,
                      user_email = :user_email,
                      updated_at = CURRENT_TIMESTAMP 
                  WHERE id = :id";

        $auth_email_hash = EncryptionHelper::generateHash($auth_email);

        if (!$bypassEmail) {
            $query .= " AND email_hash = :auth_email_hash";
        }

        $stmt = $this->conn->prepare($query);
        $stmt->bindParam(':name', $data['name']);
        $stmt->bindParam(':age', $data['age']);
        $stmt->bindParam(':gender', $data['gender']);
        $stmt->bindParam(':phone', $data['phone']);
        $stmt->bindParam(':address', $data['address']);
        $stmt->bindParam(':phone_hash', $data['phone_hash']);
        $stmt->bindParam(':email_hash', $data['email_hash']);
        $stmt->bindParam(':user_email', $data['user_email']);
        $stmt->bindParam(':id', $id);

        if (!$bypassEmail) {
            $stmt->bindParam(':auth_email_hash', $auth_email_hash);
        }

        return $stmt->execute();
    }

    /**
     * Read All (Masked)
     */
    public function readAll()
    {
        $query = "SELECT * FROM " . $this->table_name . " ORDER BY id DESC";
        $stmt = $this->conn->prepare($query);
        $stmt->execute();

        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$row) {
            $row = $this->decryptRow($row, true);
        }

        return $rows;
    }

    /**
     * Read By User (Masked)
     */
    public function readByUser($email)
    {
        $emailHash = EncryptionHelper::generateHash($email);
        $query = "SELECT * FROM " . $this->table_name . " WHERE email_hash = :hash ORDER BY id DESC";
        $stmt = $this->conn->prepare($query);
        $stmt->bindParam(":hash", $emailHash);
        $stmt->execute();

        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$row) {
            $row = $this->decryptRow($row, true);
        }

        return $rows;
    }

    /**
     * 5. Read One - Specific record (Full Data Response)
     * Updated function name as requested.
     */
    public function read($id, $auth_email)
    {
        $emailHash = EncryptionHelper::generateHash($auth_email);
        $query = "SELECT * FROM " . $this->table_name . " 
                  WHERE id = ? AND email_hash = ? 
                  LIMIT 1";

        $stmt = $this->conn->prepare($query);
        $stmt->execute([$id, $emailHash]);

        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $this->decryptRow($row, false);
    }

    /**
     * 6. Read One Public (Full Data Response)
     */
    public function readOnePublic($id)
    {
        $query = "SELECT * FROM " . $this->table_name . " WHERE id = ? LIMIT 1";

        $stmt = $this->conn->prepare($query);
        $stmt->execute([$id]);

        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $this->decryptRow($row, false);
    }

    /**
     * Delete Patient
     */
    public function delete($id, $email, $bypassEmail = false)
    {
        $query = "DELETE FROM " . $this->table_name . " WHERE id = :id";

        if (!$bypassEmail) {
            $emailHash = EncryptionHelper::generateHash($email);
            $query .= " AND email_hash = :hash";
        }

        $stmt = $this->conn->prepare($query);
        $stmt->bindParam(":id", $id);

        if (!$bypassEmail) {
            $stmt->bindParam(":hash", $emailHash);
        }

        $stmt->execute();
        return $stmt;
    }
}
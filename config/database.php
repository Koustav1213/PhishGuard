
<?php

// PhishGuard database configuration

$host = 'localhost';
$dbname = 'phishguard_db';
$username = 'root';
$password = ''; // Default XAMPP local setup

try {
    $pdo = new PDO(
        "mysql:host=$host;dbname=$dbname;charset=utf8mb4",
        $username,
        $password
    );

    // Enable PDO error reporting
    $pdo->setAttribute(
        PDO::ATTR_ERRMODE,
        PDO::ERRMODE_EXCEPTION
    );

    // Return database results as associative arrays
    $pdo->setAttribute(
        PDO::ATTR_DEFAULT_FETCH_MODE,
        PDO::FETCH_ASSOC
    );

    // Use native prepared statements
    $pdo->setAttribute(
        PDO::ATTR_EMULATE_PREPARES,
        false
    );

} catch (PDOException $e) {

    // Log the technical error privately
    error_log('PhishGuard database connection failed: ' . $e->getMessage());

    // Show a generic message to the user
    die('Database connection failed. Please check the configuration.');

}

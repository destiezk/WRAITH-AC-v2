<?php
set_time_limit(60);
ini_set('max_execution_time', 60);

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
ini_set('display_errors', 1);
ini_set('log_errors', 1);
error_reporting(E_ALL);

$logFile = 'api_debug.log';

function writeLog($message) {
    global $logFile;
    file_put_contents($logFile, date('[Y-m-d H:i:s] ') . $message . "\n", FILE_APPEND);
}

$SECRET_KEY = 'YOUR_CLIENT_SECRET_KEY';
$HMAC_SECRET = 'YOUR_64_CHAR_HEX_HMAC_SECRET';

function verifyHMAC($data, $providedSignature, $secret) {
    $calculatedSignature = hash_hmac('sha256', $data, $secret);
    return hash_equals($calculatedSignature, $providedSignature);
}

function checkNonce($nonce, $mysqli) {
    $mysqli->query("CREATE TABLE IF NOT EXISTS ac_nonces (
        nonce VARCHAR(64) PRIMARY KEY,
        created_at INT NOT NULL,
        INDEX(created_at)
    )");

    $cleanupTime = time() - 300;
    $mysqli->query("DELETE FROM ac_nonces WHERE created_at < " . $cleanupTime);

    $stmt = $mysqli->prepare("SELECT nonce FROM ac_nonces WHERE nonce = ?");
    $stmt->bind_param('s', $nonce);
    $stmt->execute();
    $stmt->store_result();

    if ($stmt->num_rows > 0) {
        $stmt->close();
        return false;
    }
    $stmt->close();

    $now = time();
    $stmt2 = $mysqli->prepare("INSERT INTO ac_nonces (nonce, created_at) VALUES (?, ?)");
    $stmt2->bind_param('si', $nonce, $now);
    $result = $stmt2->execute();
    $stmt2->close();

    return $result;
}

$userAgent = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '';
if (strpos($userAgent, 'WraithAC/2.0') === false) {
    writeLog("BLOCKED: Invalid User-Agent: " . $userAgent);
    http_response_code(403);
    echo json_encode(array("error" => "Unauthorized"));
    exit;
}

$rawInput = file_get_contents('php://input');
$data = json_decode($rawInput, true);

$action = isset($_GET['action']) ? $_GET['action'] : '';

if ($action === 'ac_login') {
    $providedSecret = isset($data['secret']) ? $data['secret'] : '';
    if ($providedSecret !== $SECRET_KEY) {
        writeLog("BLOCKED: Invalid secret key");
        http_response_code(403);
        echo json_encode(array("error" => "Unauthorized"));
        exit;
    }
}

writeLog("Security checks passed");

try {
    writeLog("=== NEW REQUEST ===");
    writeLog("Method: " . $_SERVER['REQUEST_METHOD']);
    writeLog("Action: " . $action);

    $db_host = 'localhost';
    $db_user = 'your_db_user';
    $db_pass = 'YOUR_DB_PASSWORD';
    $db_name = 'samp';

    $mysqli = new mysqli($db_host, $db_user, $db_pass, $db_name);

    if ($mysqli->connect_error) {
        writeLog("DB Error: " . $mysqli->connect_error);
        throw new Exception('Database connection failed');
    }

    $mysqli->query("DELETE FROM ac_sessions WHERE last_heartbeat < " . (time() - 120));

    $method = $_SERVER['REQUEST_METHOD'];

    if ($method === 'POST' && $action === 'ac_login') {
        writeLog("Received data: " . $rawInput);

        if (json_last_error() !== JSON_ERROR_NONE) {
            writeLog("JSON Error: " . json_last_error_msg());
            throw new Exception('Invalid JSON');
        }

        $username = isset($data['username']) ? $data['username'] : '';
        $password = isset($data['password']) ? $data['password'] : '';
        $hwid = isset($data['hwid']) ? $data['hwid'] : '';

        writeLog("Username: $username");
        writeLog("HWID: $hwid");

        if (empty($username) || empty($password)) {
            writeLog("Missing credentials");
            echo json_encode(array('success' => false, 'message' => 'Missing credentials'));
            exit;
        }

        $stmt = $mysqli->prepare("SELECT Password FROM users WHERE BINARY Username = ?");
        if (!$stmt) {
            writeLog("Prepare failed: " . $mysqli->error);
            throw new Exception('Prepare failed');
        }

        $stmt->bind_param('s', $username);
        $stmt->execute();
        $stmt->store_result();

        writeLog("User found: " . ($stmt->num_rows === 1 ? 'YES' : 'NO'));

        if ($stmt->num_rows === 1) {
            $stmt->bind_result($storedHash);
            $stmt->fetch();

            function samp_whirlpool_hash($input) {
                $binHash = hash('whirlpool', $input, true);
                $hexHash = unpack('H*', $binHash);
                return strtoupper($hexHash[1]);
            }

            $submittedHash = samp_whirlpool_hash($password);
            writeLog("Hashes match: " . ($storedHash === $submittedHash ? 'YES' : 'NO'));

            if ($storedHash === $submittedHash) {

                $stmtCleanup = $mysqli->prepare("DELETE FROM ac_sessions WHERE username = ?");
                $stmtCleanup->bind_param('s', $username);
                $stmtCleanup->execute();
                $stmtCleanup->close();

                $sessionToken = bin2hex(openssl_random_pseudo_bytes(32));
                $now = time();
                writeLog("Generating session token...");

                $mysqli->query("CREATE TABLE IF NOT EXISTS ac_sessions (
                    username VARCHAR(24) PRIMARY KEY,
                    session_token VARCHAR(64) NOT NULL,
                    hwid VARCHAR(128) NOT NULL,
                    last_heartbeat INT NOT NULL
                )");

                $stmt2 = $mysqli->prepare("INSERT INTO ac_sessions (username, session_token, hwid, last_heartbeat) VALUES (?, ?, ?, ?)");

                if (!$stmt2) {
                    writeLog("Prepare INSERT failed: " . $mysqli->error);
                    echo json_encode(array('success' => false, 'message' => 'Database error'));
                    exit;
                }

                $stmt2->bind_param('sssi', $username, $sessionToken, $hwid, $now);
                $executeResult = $stmt2->execute();

                if (!$executeResult) {
                    writeLog("Execute INSERT failed: " . $stmt2->error);
                    echo json_encode(array('success' => false, 'message' => 'Session creation failed'));
                    exit;
                }

                writeLog("Login successful! Token: " . substr($sessionToken, 0, 16) . "...");
                $stmt2->close();

                echo json_encode(array(
                    'success' => true,
                    'session_token' => $sessionToken,
                    'message' => 'AC authenticated'
                ));
            } else {
                writeLog("Invalid password");
                echo json_encode(array('success' => false, 'message' => 'Invalid password'));
            }
        } else {
            writeLog("User not found in database");
            echo json_encode(array('success' => false, 'message' => 'User not found'));
        }
        $stmt->close();
    }

    elseif ($method === 'POST' && $action === 'heartbeat') {
        writeLog("Heartbeat received: " . $rawInput);

        $sessionToken = isset($data['session_token']) ? $data['session_token'] : '';
        $acToken = isset($data['ac_token']) ? $data['ac_token'] : '';

        writeLog("Session token: " . substr($sessionToken, 0, 16) . "...");

        if (empty($sessionToken) || empty($acToken)) {
            echo json_encode(array('status' => 'missing_data'));
            exit;
        }

        $stmt = $mysqli->prepare("SELECT username FROM ac_sessions WHERE session_token = ?");
        $stmt->bind_param('s', $sessionToken);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows === 1) {
            $stmt->bind_result($username);
            $stmt->fetch();
            $stmt->close();

            writeLog("Session found for user: $username");

            $tokenParts = explode(':', $acToken);
            if (count($tokenParts) === 2) {
                list($tokenData, $signature) = $tokenParts;
                $dataParts = explode('_', $tokenData);

                if (count($dataParts) === 2) {
                    list($timestamp, $nonce) = $dataParts;
                    $tokenAge = time() - intval($timestamp);
                    writeLog("Token age: " . abs($tokenAge) . " seconds");

                    if ($tokenAge < 30) {
                        $stmt2 = $mysqli->prepare("UPDATE ac_sessions SET last_heartbeat = ? WHERE session_token = ?");
                        $now = time();
                        $stmt2->bind_param('is', $now, $sessionToken);
                        $stmt2->execute();
                        $stmt2->close();

                        writeLog("Heartbeat updated for $username");
                        echo json_encode(array('status' => 'ok'));
                    } else {
                        writeLog("Token expired (age: " . $tokenAge . "s)");
                        echo json_encode(array('status' => 'token_expired'));
                    }
                } else {
                    echo json_encode(array('status' => 'invalid_token_format'));
                }
            } else {
                echo json_encode(array('status' => 'malformed_token'));
            }
        } else {
            writeLog("Invalid session token");
            echo json_encode(array('status' => 'invalid_session'));
        }
    }

    elseif ($method === 'POST' && $action === 'validate_ac') {
        writeLog("Validate AC request: " . $rawInput);
        $username = isset($data['username']) ? $data['username'] : '';

        if (empty($username)) {
            echo json_encode(array('ac_running' => false, 'username' => ''));
            exit;
        }

        $stmt = $mysqli->prepare("SELECT last_heartbeat FROM ac_sessions WHERE username = ?");
        $stmt->bind_param('s', $username);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows === 1) {
            $stmt->bind_result($lastHeartbeat);
            $stmt->fetch();
            $isRunning = (time() - $lastHeartbeat) < 45;
            writeLog("User $username - AC running: " . ($isRunning ? 'YES' : 'NO'));

            echo json_encode(array(
                'ac_running' => $isRunning,
                'username' => $username,
                'last_heartbeat' => $lastHeartbeat
            ));
        } else {
            writeLog("No session found for user: $username");
            echo json_encode(array('ac_running' => false, 'username' => $username));
        }
        $stmt->close();
    }

    elseif ($method === 'POST' && $action === 'logout') {
        writeLog("Logout request: " . $rawInput);
        $sessionToken = isset($data['session_token']) ? $data['session_token'] : '';

        if (!empty($sessionToken)) {
            $stmt = $mysqli->prepare("DELETE FROM ac_sessions WHERE session_token = ?");
            $stmt->bind_param('s', $sessionToken);
            $stmt->execute();
            writeLog("Session deleted for token: " . substr($sessionToken, 0, 16) . "...");
            echo json_encode(array('status' => 'logged_out'));
            $stmt->close();
        } else {
            echo json_encode(array('status' => 'missing_token'));
        }
    }

    elseif ($method === 'POST' && $action === 'send_webhook') {
        set_time_limit(30);
        writeLog("Webhook relay with HMAC");

        $sessionToken = isset($data['session_token']) ? $data['session_token'] : '';
        $webhookType = isset($data['webhook_type']) ? $data['webhook_type'] : '';
        $timestamp = isset($data['timestamp']) ? intval($data['timestamp']) : 0;
        $nonce = isset($data['nonce']) ? $data['nonce'] : '';
        $signature = isset($data['signature']) ? $data['signature'] : '';

        $webhookData = '';
        if (preg_match('/"webhook_data":(\{.+\})(?:,|\})/s', $rawInput, $matches)) {
            $webhookData = $matches[1];
        }

        writeLog("Webhook data extracted: " . substr($webhookData, 0, 100) . "...");

        if (empty($sessionToken) || empty($webhookType) || empty($webhookData) || 
            empty($timestamp) || empty($nonce) || empty($signature)) {
            writeLog("BLOCKED: Missing fields");
            echo json_encode(array('success' => false, 'message' => 'Missing fields'));
            exit;
        }

        $currentTime = time();
        $timeDiff = abs($currentTime - $timestamp);

        if ($timeDiff > 30) {
            writeLog("BLOCKED: Timestamp expired (" . $timeDiff . "s)");
            echo json_encode(array('success' => false, 'message' => 'Request expired'));
            exit;
        }
        writeLog("Timestamp valid (" . $timeDiff . "s)");

        if (!checkNonce($nonce, $mysqli)) {
            writeLog("BLOCKED: REPLAY ATTACK - Duplicate nonce!");
            echo json_encode(array('success' => false, 'message' => 'Duplicate request'));
            exit;
        }
        writeLog("Nonce unique");

        $signatureData = $sessionToken . '|' . $webhookType . '|' . $timestamp . '|' . $nonce . '|' . $webhookData;

        writeLog("PHP Signature Data: " . substr($signatureData, 0, 200) . "...");
        writeLog("PHP Expected Signature: " . hash_hmac('sha256', $signatureData, $HMAC_SECRET));
        writeLog("PHP Received Signature: " . $signature);

        if (!verifyHMAC($signatureData, $signature, $HMAC_SECRET)) {
            writeLog("BLOCKED: Invalid HMAC!");
            echo json_encode(array('success' => false, 'message' => 'Invalid signature'));
            exit;
        }
        writeLog("HMAC verified");

        $stmt = $mysqli->prepare("SELECT username, hwid FROM ac_sessions WHERE session_token = ? AND last_heartbeat > ?");
        $minHeartbeat = time() - 120;
        $stmt->bind_param('si', $sessionToken, $minHeartbeat);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows !== 1) {
            writeLog("BLOCKED: Invalid session");
            echo json_encode(array('success' => false, 'message' => 'Invalid session'));
            exit;
        }

        $stmt->bind_result($username, $hwid);
        $stmt->fetch();
        $stmt->close();
        writeLog("Session valid: $username");

        $webhookUrls = array(
            'detection' => 'https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_DETECTION_TOKEN',
            'debug' => 'https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_DEBUG_TOKEN',
            'dump' => 'https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_DUMP_TOKEN',
            'v2' => 'https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_V2_TOKEN'
        );

        if (!isset($webhookUrls[$webhookType])) {
            writeLog("Invalid webhook type: " . $webhookType);
            echo json_encode(array('success' => false, 'message' => 'Invalid type'));
            exit;
        }

        $webhookUrl = $webhookUrls[$webhookType];
        writeLog("Relaying to Discord: $webhookType for $username");

        $options = array(
            'http' => array(
                'header'  => "Content-Type: application/json\r\n",
                'method'  => 'POST',
                'content' => $webhookData,
                'timeout' => 10,
                'ignore_errors' => true
            ),
            'ssl' => array(
                'verify_peer' => false,
                'verify_peer_name' => false
            )
        );

        $context = stream_context_create($options);

        writeLog("Sending to Discord via file_get_contents...");

        $response = @file_get_contents($webhookUrl, false, $context);

        $httpCode = 0;
        if (isset($http_response_header) && is_array($http_response_header)) {
            foreach ($http_response_header as $header) {
                if (preg_match('/^HTTP\/\d\.\d\s+(\d+)/', $header, $matches)) {
                    $httpCode = intval($matches[1]);
                    break;
                }
            }
        }

        writeLog("Discord HTTP Code: " . $httpCode);

        if ($response === false) {
            $error = error_get_last();
            writeLog("Discord send failed: " . print_r($error, true));
            echo json_encode(array('success' => false, 'message' => 'Discord error'));
        } else {
            writeLog("Webhook sent to Discord");
            echo json_encode(array('success' => true));
        }
    }

    else {
        writeLog("Unknown action: $action");
        echo json_encode(array('error' => 'Unknown action'));
    }

    $mysqli->close();

} catch (Exception $e) {
    writeLog("Exception: " . $e->getMessage());
    echo json_encode(array('error' => $e->getMessage()));
}
?>


<?php
require_once __DIR__ . '/../config/database.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /phishguard/pages/analyze-message.php');
    exit;
}

$message = trim($_POST['message'] ?? '');
$messageType = $_POST['message_type'] ?? 'email';

$allowedTypes = ['email', 'sms', 'other'];

if ($message === '') {
    die('Please enter a message to analyze.');
}

if (!in_array($messageType, $allowedTypes, true)) {
    die('Invalid message type.');
}

if (strlen($message) > 20000) {
    die('Message is too long. Maximum allowed size is 20,000 bytes.');
}

// Initialize analysis
$score = 0;
$findings = [];
$recommendations = [];

function addMessageFinding(&$score, &$findings, $title, $description, $points) {
    $score += $points;

    $findings[] = [
        'title' => $title,
        'description' => $description,
        'points' => $points
    ];
}

// 1. Detect urgent or threatening language
$urgentWords = [
    'immediately',
    'urgent',
    'act now',
    'within 24 hours',
    'account blocked',
    'account suspended',
    'limited time',
    'final warning',
    'expires today'
];

foreach ($urgentWords as $word) {
    if (stripos($message, $word) !== false) {
        addMessageFinding(
            $score,
            $findings,
            'Urgent or threatening language',
            'The message contains pressure tactics such as "' . $word . '". Scammers often create urgency to influence decisions.',
            15
        );
        break;
    }
}

// 2. Detect requests for sensitive information
$sensitiveWords = [
    'password',
    'otp',
    'one time password',
    'pin',
    'cvv',
    'card number',
    'bank details',
    'login credentials'
];

foreach ($sensitiveWords as $word) {
    if (stripos($message, $word) !== false) {
        addMessageFinding(
            $score,
            $findings,
            'Sensitive information request',
            'The message mentions sensitive information such as "' . $word . '". Never share passwords, OTPs or banking credentials through an unsolicited message.',
            25
        );
        break;
    }
}

// 3. Detect suspicious action phrases
$actionWords = [
    'verify your account',
    'click here',
    'update your account',
    'confirm your identity',
    'login now',
    'claim your reward',
    'unlock your account',
    'make payment'
];

foreach ($actionWords as $word) {
    if (stripos($message, $word) !== false) {
        addMessageFinding(
            $score,
            $findings,
            'Suspicious action request',
            'The message asks the recipient to perform an action: "' . $word . '". Verify such requests independently.',
            10
        );
        break;
    }
}

// 4. Extract URLs from the message
preg_match_all(
    '~(?:https?://|www\.)[^\s<>"\']+~i',
    $message,
    $matches
);

$extractedUrls = array_unique($matches[0]);

if (!empty($extractedUrls)) {
    addMessageFinding(
        $score,
        $findings,
        'Links detected in message',
        count($extractedUrls) . ' link(s) were found. Links in unexpected messages should be treated cautiously.',
        10
    );

    // Check links for basic suspicious patterns
    foreach ($extractedUrls as $url) {
        $checkUrl = preg_replace('/[.,!?;:)\]]+$/', '', $url);

        if (stripos($checkUrl, 'bit.ly') !== false ||
            stripos($checkUrl, 'tinyurl.com') !== false ||
            stripos($checkUrl, 't.co/') !== false) {

            addMessageFinding(
                $score,
                $findings,
                'Shortened URL detected',
                'A shortened link was found: ' . $checkUrl . '. Its final destination is not visible from the message.',
                15
            );

            break;
        }
    }
}

// 5. Detect suspicious financial or reward language
$financialWords = [
    'lottery winner',
    'you have won',
    'free gift',
    'cash prize',
    'refund approved',
    'receive money',
    'bank transfer'
];

foreach ($financialWords as $word) {
    if (stripos($message, $word) !== false) {
        addMessageFinding(
            $score,
            $findings,
            'Suspicious financial or reward claim',
            'The message contains a financial or reward-related phrase: "' . $word . '". Unexpected prizes or payment claims may be fraudulent.',
            15
        );
        break;
    }
}

// 6. Calculate final score
$score = min($score, 100);

if ($score >= 75) {
    $riskLevel = 'critical';
} elseif ($score >= 50) {
    $riskLevel = 'high';
} elseif ($score >= 25) {
    $riskLevel = 'medium';
} else {
    $riskLevel = 'low';
}

// 7. Generate recommendations
if ($riskLevel === 'critical' || $riskLevel === 'high') {
    $recommendations[] = 'Do not click links or reply to this message.';
    $recommendations[] = 'Do not share passwords, OTPs, PINs or banking details.';
    $recommendations[] = 'Verify the message through the organisation official website or phone number.';
} elseif ($riskLevel === 'medium') {
    $recommendations[] = 'Review the message carefully before taking action.';
    $recommendations[] = 'Verify the sender and any links independently.';
    $recommendations[] = 'Avoid sharing personal or financial information.';
} else {
    $recommendations[] = 'No configured high-risk indicators were detected.';
    $recommendations[] = 'Still verify the sender before trusting the message.';
}

// 8. Save analysis in database
$inputValue = $message;

try {
    $stmt = $pdo->prepare("
        INSERT INTO analyses
        (user_id, analysis_type, input_value, risk_score, risk_level, findings, recommendations)
        VALUES
        (NULL, 'message', :input_value, :risk_score, :risk_level, :findings, :recommendations)
    ");

    $stmt->execute([
        ':input_value' => $inputValue,
        ':risk_score' => $score,
        ':risk_level' => $riskLevel,
        ':findings' => json_encode($findings),
        ':recommendations' => json_encode($recommendations)
    ]);

    $analysisId = $pdo->lastInsertId();

} catch (PDOException $e) {
    error_log('PhishGuard message analysis error: ' . $e->getMessage());
    die('Unable to save the analysis. Please try again.');
}

// 9. Redirect to analysis details page
header('Location: /phishguard/pages/analysis-details.php?id=' . $analysisId);
exit;
?>

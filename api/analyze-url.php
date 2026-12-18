
<?php

require_once __DIR__ . '/../config/database.php';

function escapeOutput($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /phishguard/pages/analyze-url.php');
    exit;
}

$url = trim($_POST['url'] ?? '');

if ($url === '' || strlen($url) > 2048) {
    die('Invalid URL. Please enter a URL within 2048 characters.');
}

/*
|--------------------------------------------------------------------------
| URL validation
|--------------------------------------------------------------------------
*/

if (!filter_var($url, FILTER_VALIDATE_URL)) {
    die('Invalid URL format. Please enter a valid website URL.');
}

$parsedUrl = parse_url($url);

if (!$parsedUrl || empty($parsedUrl['host'])) {
    die('Unable to identify the domain.');
}

$scheme = strtolower($parsedUrl['scheme'] ?? '');

if (!in_array($scheme, ['http', 'https'], true)) {
    die('Only HTTP and HTTPS URLs are supported.');
}

$host = strtolower($parsedUrl['host']);
$hostname = rtrim($host, '.');

$score = 0;
$findings = [];
$recommendations = [];

/*
|--------------------------------------------------------------------------
| Helper function to add findings
|--------------------------------------------------------------------------
*/

function addFinding(&$score, &$findings, $title, $description, $points)
{
    $score += $points;

    $findings[] = [
        'title' => $title,
        'description' => $description,
        'points' => $points
    ];
}

/*
|--------------------------------------------------------------------------
| Brand impersonation detection
|--------------------------------------------------------------------------
*/

$knownBrands = [
    'PayPal' => [
        'paypal.com',
        'paypal.co.uk',
        'paypal.ca',
        'paypal.in'
    ],
    'Google' => [
        'google.com',
        'google.co.in',
        'google.co.uk'
    ],
    'Microsoft' => [
        'microsoft.com',
        'microsoftonline.com',
        'live.com',
        'outlook.com'
    ],
    'Amazon' => [
        'amazon.com',
        'amazon.in',
        'amazon.co.uk'
    ],
    'Apple' => [
        'apple.com',
        'icloud.com'
    ],
    'Facebook' => [
        'facebook.com',
        'fb.com'
    ],
    'Instagram' => [
        'instagram.com'
    ],
    'Netflix' => [
        'netflix.com'
    ],
    'LinkedIn' => [
        'linkedin.com'
    ],
    'Flipkart' => [
        'flipkart.com'
    ],
    'PhonePe' => [
        'phonepe.com'
    ],
    'Paytm' => [
        'paytm.com'
    ]
];

$detectedBrands = [];
$legitimateBrandDomains = [];

/*
 * Check whether the hostname belongs to a known
 * official brand domain or one of its subdomains.
 */

foreach ($knownBrands as $brandName => $officialDomains) {

    foreach ($officialDomains as $officialDomain) {

        if (
            $hostname === $officialDomain ||
            substr(
                $hostname,
                -strlen('.' . $officialDomain)
            ) === '.' . $officialDomain
        ) {
            $legitimateBrandDomains[] = $brandName;
            break;
        }
    }
}

/*
 * Look for brand names in the hostname.
 * A brand in an unrelated hostname may indicate
 * possible impersonation.
 */

foreach ($knownBrands as $brandName => $officialDomains) {

    $brandToken = strtolower($brandName);

    if (strpos($hostname, $brandToken) !== false) {

        if (!in_array($brandName, $legitimateBrandDomains, true)) {
            $detectedBrands[] = $brandName;
        }
    }
}

/*
 * Add a finding when a brand name appears
 * in a hostname that is not on its known
 * official-domain list.
 */

if (!empty($detectedBrands)) {

    addFinding(
        $score,
        $findings,
        'Possible brand impersonation',
        'The hostname contains the following brand name(s), '
            . 'but does not match the configured official domains: '
            . implode(', ', $detectedBrands)
            . '. This may indicate a lookalike or deceptive domain.',
        25
    );
}

/*
|--------------------------------------------------------------------------
| Lookalike domain detection
|--------------------------------------------------------------------------
*/

$lookalikeMatches = [];

/*
 * Skip common hostname labels that are not
 * usually the registered domain name.
 */

$ignoredLabels = [
    'www',
    'mail',
    'webmail',
    'login',
    'secure',
    'account',
    'accounts',
    'portal',
    'app',
    'support'
];

$hostnameLabels = preg_split('/[.\-_]+/', $hostname);

foreach ($knownBrands as $brandName => $officialDomains) {

    /*
     * If the hostname already belongs to a known
     * official brand domain, do not flag it.
     */

    if (in_array($brandName, $legitimateBrandDomains, true)) {
        continue;
    }

    /*
     * Get the main brand label from its official
     * domains, such as paypal from paypal.com.
     */

    $brandLabels = [];

    foreach ($officialDomains as $officialDomain) {
        $parts = explode('.', $officialDomain);

        if (!empty($parts[0])) {
            $brandLabels[] = strtolower($parts[0]);
        }
    }

    $brandLabels = array_unique($brandLabels);

    foreach ($hostnameLabels as $label) {

        $label = strtolower($label);

        if (
            $label === '' ||
            in_array($label, $ignoredLabels, true)
        ) {
            continue;
        }

        foreach ($brandLabels as $brandLabel) {

            /*
             * Exact brand names are handled by
             * the brand impersonation detector.
             */

            if ($label === $brandLabel) {
                continue;
            }

            $distance = levenshtein($label, $brandLabel);

            /*
             * Only compare labels of reasonable
             * length to reduce false positives.
             */

            if (strlen($brandLabel) < 5) {
                continue;
            }

            /*
             * Allow up to 1 character difference
             * for shorter names and 2 for longer
             * names such as Microsoft.
             */

            $allowedDistance = strlen($brandLabel) >= 8 ? 2 : 1;

            /*
             * Explicitly allow common two-character
             * substitutions in selected brands,
             * such as g00gle for google.
             */

            if (
                $brandLabel === 'google' &&
                $distance === 2 &&
                str_replace('0', 'o', $label) === 'google'
            ) {
                $allowedDistance = 2;
            }

            if (
                $distance > 0 &&
                $distance <= $allowedDistance
            ) {
                $lookalikeMatches[] = [
                    'brand' => $brandName,
                    'label' => $label,
                    'distance' => $distance
                ];

                break;
            }
        }
    }
}

/*
 * Add a single finding for all detected
 * lookalike domain candidates.
 */

if (!empty($lookalikeMatches)) {

    $matchDescriptions = [];

    foreach ($lookalikeMatches as $match) {

        $matchDescriptions[] =
            $match['label']
            . ' may imitate '
            . $match['brand'];
    }

    addFinding(
        $score,
        $findings,
        'Possible lookalike domain',
        'The hostname contains labels that are similar to known brand names: '
            . implode('; ', array_unique($matchDescriptions))
            . '. This may indicate typosquatting or a deceptive domain.',
        20
    );
}

/*
|--------------------------------------------------------------------------
| 1. Check URL length
|--------------------------------------------------------------------------
*/

if (strlen($url) > 100) {
    addFinding(
        $score,
        $findings,
        'Long URL',
        'The URL is unusually long and may be difficult to inspect.',
        10
    );
}

/*
|--------------------------------------------------------------------------
| 2. Check for IP address as hostname
|--------------------------------------------------------------------------
*/

if (filter_var($hostname, FILTER_VALIDATE_IP)) {
    addFinding(
        $score,
        $findings,
        'IP address used as hostname',
        'The URL uses an IP address instead of a regular domain name.',
        25
    );
}

/*
|--------------------------------------------------------------------------
| 3. Check for @ symbol
|--------------------------------------------------------------------------
*/

if (strpos($url, '@') !== false) {
    addFinding(
        $score,
        $findings,
        'At-sign in URL',
        'The URL contains an @ symbol, which can make the actual destination confusing.',
        20
    );
}

/*
|--------------------------------------------------------------------------
| 4. Check for excessive subdomains
|--------------------------------------------------------------------------
*/

$domainParts = explode('.', $hostname);

if (count($domainParts) >= 5) {
    addFinding(
        $score,
        $findings,
        'Excessive subdomains',
        'The hostname contains several domain labels and may be designed to look misleading.',
        15
    );
}

/*
|--------------------------------------------------------------------------
| 5. Check for suspicious keywords
|--------------------------------------------------------------------------
*/

$suspiciousKeywords = [
    'login',
    'verify',
    'verification',
    'secure',
    'account',
    'update',
    'password',
    'banking',
    'wallet',
    'signin',
    'confirm',
    'payment'
];

$matchedKeywords = [];

foreach ($suspiciousKeywords as $keyword) {
    if (stripos($url, $keyword) !== false) {
        $matchedKeywords[] = $keyword;
    }
}

if (!empty($matchedKeywords)) {
    addFinding(
        $score,
        $findings,
        'Suspicious keywords',
        'The URL contains words commonly used in phishing messages: '
            . implode(', ', $matchedKeywords),
        10
    );
}

/*
|--------------------------------------------------------------------------
| 6. Check for hyphens in hostname
|--------------------------------------------------------------------------
*/

if (strpos($hostname, '-') !== false) {
    addFinding(
        $score,
        $findings,
        'Hyphen in hostname',
        'The hostname contains a hyphen. This can sometimes be used in deceptive domain names.',
        5
    );
}

/*
|--------------------------------------------------------------------------
| 7. Check for URL encoding
|--------------------------------------------------------------------------
*/

if (preg_match('/%[0-9a-f]{2}/i', $url)) {
    addFinding(
        $score,
        $findings,
        'Encoded characters',
        'The URL contains percent-encoded characters that may obscure parts of the address.',
        10
    );
}

/*
|--------------------------------------------------------------------------
| 8. Check for multiple redirects or nested URLs
|--------------------------------------------------------------------------
*/

if (substr_count(strtolower($url), 'http') > 1) {
    addFinding(
        $score,
        $findings,
        'Nested URL or redirect pattern',
        'The URL contains multiple HTTP references, which may indicate a redirect pattern.',
        15
    );
}

/*
|--------------------------------------------------------------------------
| 9. Check for suspicious file extensions
|--------------------------------------------------------------------------
*/

$suspiciousExtensions = [
    '.exe',
    '.scr',
    '.bat',
    '.cmd',
    '.js',
    '.vbs',
    '.msi'
];

$path = strtolower($parsedUrl['path'] ?? '');

foreach ($suspiciousExtensions as $extension) {
    if (substr($path, -strlen($extension)) === $extension) {
        addFinding(
            $score,
            $findings,
            'Potentially dangerous file extension',
            'The URL path ends with a file extension commonly associated with executable or script files.',
            20
        );

        break;
    }
}

/*
|--------------------------------------------------------------------------
| 10. Calculate final risk score
|--------------------------------------------------------------------------
*/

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

/*
|--------------------------------------------------------------------------
| Risk level description
|--------------------------------------------------------------------------
*/

$riskDescriptions = [
    'low' => 'Few suspicious indicators were detected.',
    'medium' => 'Some suspicious characteristics were detected.',
    'high' => 'Multiple suspicious indicators were detected.',
    'critical' => 'Many suspicious indicators were detected. Treat this URL with extreme caution.'
];

$riskDescription = $riskDescriptions[$riskLevel];

/*
|--------------------------------------------------------------------------
| Recommendations
|--------------------------------------------------------------------------
*/

if ($riskLevel === 'critical' || $riskLevel === 'high') {
    $recommendations[] = 'Avoid opening this URL unless its legitimacy has been independently verified.';
    $recommendations[] = 'Do not enter passwords, payment details, or personal information.';
    $recommendations[] = 'Verify the domain through the official website or organization.';
} elseif ($riskLevel === 'medium') {
    $recommendations[] = 'Review the URL carefully before opening it.';
    $recommendations[] = 'Check whether the domain belongs to the expected organization.';
    $recommendations[] = 'Avoid entering sensitive information if you are unsure.';
} else {
    $recommendations[] = 'No major suspicious patterns were detected by the current checks.';
    $recommendations[] = 'Still verify the website before entering sensitive information.';
}

/*
|--------------------------------------------------------------------------
| Save analysis to database
|--------------------------------------------------------------------------
*/

$findingsJson = json_encode($findings, JSON_UNESCAPED_UNICODE);
$recommendationsJson = json_encode($recommendations, JSON_UNESCAPED_UNICODE);

try {
    $stmt = $pdo->prepare("
        INSERT INTO analyses
        (
            user_id,
            analysis_type,
            input_value,
            risk_score,
            risk_level,
            findings,
            recommendations
        )
        VALUES
        (
            NULL,
            'url',
            :input_value,
            :risk_score,
            :risk_level,
            :findings,
            :recommendations
        )
    ");

    $stmt->execute([
        ':input_value' => $url,
        ':risk_score' => $score,
        ':risk_level' => $riskLevel,
        ':findings' => $findingsJson,
        ':recommendations' => $recommendationsJson
    ]);

    $analysisId = $pdo->lastInsertId();

} catch (PDOException $e) {
    error_log('PhishGuard analysis save error: ' . $e->getMessage());
    die('Unable to save the analysis. Please try again.');
}

/*
|--------------------------------------------------------------------------
| Display results
|--------------------------------------------------------------------------
*/

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';

?>

<main class="main-content">

    <div class="topbar">
        <div>
            <h2>Analysis Results</h2>
            <p>URL analysis completed.</p>
        </div>
    </div>

    
<section class="panel risk-panel">

    <div class="panel-header">
        <h3>Risk Assessment</h3>
        <p>Analysis ID: <?php echo escapeOutput($analysisId); ?></p>
    </div>

    <div class="risk-summary risk-<?php echo escapeOutput($riskLevel); ?>">

        <div class="risk-score-circle">

            <span class="risk-score-number">
                <?php echo escapeOutput($score); ?>
            </span>

            <span class="risk-score-outof">
                / 100
            </span>

        </div>

        <div class="risk-summary-details">

            <span class="risk-label">
                <?php echo strtoupper(escapeOutput($riskLevel)); ?> RISK
            </span>

            <h3>
                <?php echo escapeOutput($riskDescription); ?>
            </h3>

            <p>
                <?php echo escapeOutput($url); ?>
            </p>

        </div>

    </div>

    <div class="risk-meter-container">

        <div class="risk-meter-labels">
            <span>Low</span>
            <span>Medium</span>
            <span>High</span>
            <span>Critical</span>
        </div>

        <div
            class="risk-meter"
            role="progressbar"
            aria-label="URL risk score"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow="<?php echo escapeOutput($score); ?>"
        >

            <div
                class="risk-meter-fill risk-fill-<?php echo escapeOutput($riskLevel); ?>"
                style="width: <?php echo (int)$score; ?>%;"
            ></div>

        </div>

    </div>

    <div class="risk-score-explanation">

        <h4>How to interpret this score</h4>

        <p>
            The score represents suspicious indicators detected
            by PhishGuard's current heuristic checks.
            It is not a confirmed maliciousness verdict.
        </p>

        <p>
            A score of 0 means no configured indicators matched.
            It does not mean the website is verified safe.
        </p>

    </div>

</section>

        </div>

        <p><strong>Analyzed URL:</strong></p>

        <p style="word-break: break-all;">
            <?php echo escapeOutput($url); ?>
        </p>

        <div class="stat-card">
            <h3><?php echo escapeOutput($score); ?>/100</h3>
            <p>Risk Score</p>
            <h4><?php echo strtoupper(escapeOutput($riskLevel)); ?> RISK</h4>
        </div>

        <p>
            <strong>Analysis ID:</strong>
            <?php echo escapeOutput($analysisId); ?>
        </p>

    </section>

    <section class="panel">

        <div class="panel-header">
            <h3>Detected Indicators</h3>
        </div>

        <?php if (empty($findings)): ?>

            <p>No suspicious indicators were detected by the current checks.</p>

        <?php else: ?>

            <?php foreach ($findings as $finding): ?>

                <div class="intelligence-card">

                    <h4>
                        <?php echo escapeOutput($finding['title']); ?>
                    </h4>

                    <p>
                        <?php echo escapeOutput($finding['description']); ?>
                    </p>

                   
<div class="finding-score">
    <span class="finding-score-label">
        Risk contribution
    </span>

    <span class="finding-score-value">
        +<?php echo escapeOutput($finding['points']); ?> points
    </span>
</div>


                </div>

            <?php endforeach; ?>

        <?php endif; ?>

    </section>

    <section class="panel">

        <div class="panel-header">
            <h3>Recommendations</h3>
        </div>

        <?php foreach ($recommendations as $recommendation): ?>

            <p>
                <i class="fa-solid fa-check"></i>
                <?php echo escapeOutput($recommendation); ?>
            </p>

        <?php endforeach; ?>

    </section>

    <section class="panel">

        <p>
            <strong>Important:</strong>
            This score is based on heuristic URL checks, not a confirmed
            threat-intelligence verdict. A low score does not guarantee
            that a website is safe.
        </p>

        <a href="/phishguard/pages/analyze-url.php" class="btn-primary">
            Analyze Another URL
        </a>

    </section>

</main>

<?php
require_once __DIR__ . '/../includes/footer.php';
?>

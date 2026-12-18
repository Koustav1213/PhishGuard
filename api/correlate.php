
<?php
require_once __DIR__ . '/../config/database.php';

header('Content-Type: application/json; charset=utf-8');

// Extract URLs from submitted text
function phishguardCorrelationExtractUrls($text) {
    preg_match_all(
        '~(?:https?://|www\.)[^\s<>"\']+~i',
        $text,
        $matches
    );

    return array_unique(array_map(
        fn($url) => rtrim($url, '.,!?;:)]}'),
        $matches[0]
    ));
}

// Extract hostname from a URL
function phishguardCorrelationGetHostname($url) {
    if (stripos($url, 'www.') === 0) {
        $url = 'http://' . $url;
    }

    $hostname = parse_url($url, PHP_URL_HOST);

    if (!$hostname) {
        return null;
    }

    return strtolower(rtrim($hostname, '.'));
}

try {

    // Fetch latest analyses
    $stmt = $pdo->query("
        SELECT id, analysis_type, input_value,
               risk_score, risk_level, created_at
        FROM analyses
        ORDER BY created_at DESC
        LIMIT 100
    ");

    $analyses = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $correlations = [];

    // Common legitimate domains excluded from
    // hostname-only correlation.
    $trustedDomains = [
        'google.com',
        'microsoft.com',
        'apple.com',
        'amazon.com',
        'facebook.com',
        'instagram.com',
        'linkedin.com',
        'youtube.com',
        'bittorrent.com'
    ];

    $brands = [
        'paypal',
        'google',
        'microsoft',
        'amazon',
        'apple',
        'facebook',
        'instagram',
        'netflix',
        'linkedin',
        'flipkart',
        'phonepe',
        'paytm'
    ];

    $count = count($analyses);

    // Compare every pair of analyses
    for ($i = 0; $i < $count; $i++) {

        for ($j = $i + 1; $j < $count; $j++) {

            $first = $analyses[$i];
            $second = $analyses[$j];

            $reasons = [];

            // Extract URLs
            $firstUrls = phishguardCorrelationExtractUrls(
                $first['input_value']
            );

            $secondUrls = phishguardCorrelationExtractUrls(
                $second['input_value']
            );

            // 1. Exact URL matching
            $commonUrls = array_intersect(
                $firstUrls,
                $secondUrls
            );

            if (!empty($commonUrls)) {
                $reasons[] = [
                    'type' => 'exact_url_match',
                    'strength' => 'strong',
                    'description' => 'Both analyses contain the same URL.',
                    'matches' => array_values($commonUrls)
                ];
            }

            // 2. Shared hostname detection
            $firstHosts = [];
            $secondHosts = [];

            foreach ($firstUrls as $url) {
                $host = phishguardCorrelationGetHostname($url);

                if ($host) {
                    $firstHosts[] = $host;
                }
            }

            foreach ($secondUrls as $url) {
                $host = phishguardCorrelationGetHostname($url);

                if ($host) {
                    $secondHosts[] = $host;
                }
            }

            $commonHosts = array_intersect(
                array_unique($firstHosts),
                array_unique($secondHosts)
            );

            // Do not treat commonly used legitimate domains
            // as suspicious merely because they are shared.
            $suspiciousSharedHosts = [];

            foreach ($commonHosts as $host) {

                $isTrusted = false;

                foreach ($trustedDomains as $trustedDomain) {
                    if (
                        $host === $trustedDomain ||
                        str_ends_with($host, '.' . $trustedDomain)
                    ) {
                        $isTrusted = true;
                        break;
                    }
                }

                if (!$isTrusted) {
                    $suspiciousSharedHosts[] = $host;
                }
            }

            if (!empty($suspiciousSharedHosts)) {
                $reasons[] = [
                    'type' => 'shared_domain',
                    'strength' => 'moderate',
                    'description' => 'Both analyses contain links using the same non-allowlisted hostname.',
                    'matches' => array_values($suspiciousSharedHosts)
                ];
            }

            // 3. Shared brand keyword detection
            $firstText = strtolower($first['input_value']);
            $secondText = strtolower($second['input_value']);

            $commonBrands = [];

            foreach ($brands as $brand) {

                if (
                    strpos($firstText, $brand) !== false &&
                    strpos($secondText, $brand) !== false
                ) {
                    $commonBrands[] = $brand;
                }
            }

            if (!empty($commonBrands)) {
                $reasons[] = [
                    'type' => 'shared_brand_indicator',
                    'strength' => 'weak',
                    'description' => 'Both analyses contain the same brand-related keyword. This is contextual similarity, not proof of a connection.',
                    'matches' => array_values($commonBrands)
                ];
            }

            // Determine overall correlation strength
            if (!empty($reasons)) {

                $strengths = array_column($reasons, 'strength');

                if (in_array('strong', $strengths, true)) {
                    $overallStrength = 'strong';
                } elseif (in_array('moderate', $strengths, true)) {
                    $overallStrength = 'moderate';
                } else {
                    $overallStrength = 'weak';
                }

                $correlations[] = [
                    'analysis_1' => (int) $first['id'],
                    'analysis_2' => (int) $second['id'],
                    'correlation_strength' => $overallStrength,
                    'reasons' => $reasons
                ];
            }
        }
    }

    // Count correlation strengths
    $strongCount = 0;
    $moderateCount = 0;
    $weakCount = 0;

    foreach ($correlations as $correlation) {

        if ($correlation['correlation_strength'] === 'strong') {
            $strongCount++;
        } elseif ($correlation['correlation_strength'] === 'moderate') {
            $moderateCount++;
        } else {
            $weakCount++;
        }
    }

    echo json_encode([
        'success' => true,
        'total_analyses' => $count,
        'total_correlations' => count($correlations),

        'correlation_summary' => [
            'strong' => $strongCount,
            'moderate' => $moderateCount,
            'weak' => $weakCount
        ],

        'correlations' => $correlations

    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

} catch (PDOException $e) {

    error_log('PhishGuard correlation error: ' . $e->getMessage());

    http_response_code(500);

    echo json_encode([
        'success' => false,
        'message' => 'Unable to perform correlation analysis.'
    ]);
}

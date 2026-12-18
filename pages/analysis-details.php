
<?php
require_once __DIR__ . '/../config/database.php';

$pageTitle = 'Analysis Details - PhishGuard';

$analysis = null;
$findings = [];
$recommendations = [];
$errorMessage = '';

$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if (!$id || $id < 1) {
    $errorMessage = 'Invalid analysis ID.';
} else {
    try {
        $stmt = $pdo->prepare("
            SELECT *
            FROM analyses
            WHERE id = :id
            LIMIT 1
        ");

        $stmt->execute(['id' => $id]);

        $analysis = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$analysis) {
            $errorMessage = 'Analysis record not found.';
        } else {
            $findings = json_decode(
                $analysis['findings'] ?? '[]',
                true
            );

            $recommendations = json_decode(
                $analysis['recommendations'] ?? '[]',
                true
            );

            if (!is_array($findings)) {
                $findings = [];
            }

            if (!is_array($recommendations)) {
                $recommendations = [];
            }
        }

    } catch (PDOException $e) {
        $errorMessage = 'Unable to load analysis details.';
    }
}

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';
?>

<main class="main-content">

    <div class="page-header">
        <div>
            <h1>Analysis Details</h1>
            <p>Detailed findings and risk assessment for this scan.</p>
        </div>

       <div class="report-actions">
    <a
        href="/phishguard/pages/history.php"
        class="view-link"
    >
        &larr; Back to History
    </a>

    <button
        type="button"
        class="btn-primary no-print"
        onclick="window.print()"
    >
        <i class="fa-solid fa-file-pdf"></i>
        Export Investigation Report
    </button>
</div>
    </div>

    <?php if ($errorMessage): ?>

        <section class="panel">
            <div class="empty-state">
                <h3>Unable to display analysis</h3>
                <p>
                    <?= htmlspecialchars(
                        $errorMessage,
                        ENT_QUOTES,
                        'UTF-8'
                    ); ?>
                </p>

                <a
                    href="/phishguard/pages/history.php"
                    class="btn-primary"
                >
                    Return to History
                </a>
            </div>
        </section>

    <?php else: ?>

        <?php
        $score = max(
            0,
            min(100, (int) $analysis['risk_score'])
        );

        $riskLevel = strtolower($analysis['risk_level']);

        $riskClass = 'risk-' . $riskLevel;

        $riskDescriptions = [
            'low' => 'Few or no configured suspicious indicators were detected.',
            'medium' => 'Some suspicious indicators were detected. Review the findings carefully.',
            'high' => 'Multiple or significant suspicious indicators were detected.',
            'critical' => 'The configured indicators suggest a very high level of risk.'
        ];

        $riskDescription = $riskDescriptions[$riskLevel]
            ?? 'Review the detected indicators carefully.';
        ?>

        <!-- Analysis Overview -->
        <section class="panel">

            <div class="panel-header">
                <h2>Analysis Overview</h2>

                <span>
                    Analysis #<?= (int) $analysis['id']; ?>
                </span>
            </div>

            <div class="analysis-detail-grid">

                <div class="detail-item">
                    <span class="detail-label">Analysis Type</span>
                    <strong>
                     <?= htmlspecialchars(
    $analysis['analysis_type'] === 'message'
        ? 'Email / SMS Message'
        : 'URL',
    ENT_QUOTES,
    'UTF-8'
); ?>
                    </strong>
                </div>

                <div class="detail-item">
                    <span class="detail-label">Analysis Date</span>
                    <strong>
                        <?= htmlspecialchars(
                            $analysis['created_at'],
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                    </strong>
                </div>

                <div class="detail-item">
                    <span class="detail-label">Risk Level</span>
                    <span class="risk-badge <?= htmlspecialchars(
                        $riskClass,
                        ENT_QUOTES,
                        'UTF-8'
                    ); ?>">
                        <?= htmlspecialchars(
                            ucfirst($riskLevel),
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                    </span>
                </div>

                <div class="detail-item">
                    <span class="detail-label">Risk Score</span>
                    <strong><?= $score; ?>/100</strong>
                </div>

            </div>

        </section>

        <!-- Submitted Input -->
        <section class="panel">

            <div class="panel-header">
                <h2>Submitted Input</h2>
            </div>

            <div class="submitted-input">
                <?= htmlspecialchars(
                    $analysis['input_value'],
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>
            </div>

        </section>

        <!-- Risk Assessment -->
        <section class="panel risk-panel">

            <div class="panel-header">
                <h2>Risk Assessment</h2>
            </div>

            <div class="risk-summary">

                <div class="risk-score-circle <?= htmlspecialchars(
                    'risk-' . $riskLevel,
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>">

                    <span class="risk-score-number">
                        <?= $score; ?>
                    </span>

                    <span class="risk-score-outof">
                        / 100
                    </span>

                </div>

                <div class="risk-summary-text">

                    <span class="risk-label <?= htmlspecialchars(
                        $riskClass,
                        ENT_QUOTES,
                        'UTF-8'
                    ); ?>">
                        <?= htmlspecialchars(
                            ucfirst($riskLevel),
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?> Risk
                    </span>

                    <p>
                        <?= htmlspecialchars(
                            $riskDescription,
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                    </p>

                </div>

            </div>

            <div
                class="risk-meter"
                role="progressbar"
                aria-label="Risk score"
                aria-valuemin="0"
                aria-valuemax="100"
                aria-valuenow="<?= $score; ?>"
            >
                <div
                    class="risk-meter-fill risk-fill-<?= htmlspecialchars(
                        $riskLevel,
                        ENT_QUOTES,
                        'UTF-8'
                    ); ?>"
                    style="width: <?= $score; ?>%;"
                ></div>
            </div>

            <p class="risk-score-explanation">
                This score is based on configured heuristic indicators.
              A score of 0 means no configured indicators matched.
It does not guarantee that the submitted URL or message is safe.
            </p>

        </section>

        <!-- Findings -->
        <section class="panel">

            <div class="panel-header">
                <h2>Detected Findings</h2>

                <span>
                    <?= count($findings); ?> findings
                </span>
            </div>

            <?php if (empty($findings)): ?>

                <div class="empty-state">
                    <p>No suspicious indicators were recorded for this analysis.</p>
                </div>

            <?php else: ?>

                <div class="findings-list">

                    <?php foreach ($findings as $finding): ?>

                        <div class="finding-card">

                            <div class="finding-header">

                                <h3>
                                    <?= htmlspecialchars(
                                        $finding['title'] ?? 'Finding',
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ); ?>
                                </h3>

                                <span class="finding-score">
                                    +<?= (int) ($finding['points'] ?? 0); ?>
                                </span>

                            </div>

                            <p>
                                <?= htmlspecialchars(
                                    $finding['description'] ?? '',
                                    ENT_QUOTES,
                                    'UTF-8'
                                ); ?>
                            </p>

                        </div>

                    <?php endforeach; ?>

                </div>

            <?php endif; ?>

        </section>

        <!-- Recommendations -->
        <section class="panel">

            <div class="panel-header">
                <h2>Recommendations</h2>
            </div>

            <?php if (empty($recommendations)): ?>

                <div class="empty-state">
                    <p>No recommendations were recorded for this analysis.</p>
                </div>

            <?php else: ?>

                <ul class="recommendation-list">

                    <?php foreach ($recommendations as $recommendation): ?>

                        <li>
                            <?= htmlspecialchars(
                                is_string($recommendation)
                                    ? $recommendation
                                    : '',
                                ENT_QUOTES,
                                'UTF-8'
                            ); ?>
                        </li>

                    <?php endforeach; ?>

                </ul>

            <?php endif; ?>

        </section>

          <p class="history-note">
    PhishGuard provides heuristic analysis of URLs, emails and SMS
    messages for investigation and awareness purposes. Always verify
    suspicious information through trusted sources.
</p>
        </p>

    <?php endif; ?>

</main>

<?php
require_once __DIR__ . '/../includes/footer.php';
?>

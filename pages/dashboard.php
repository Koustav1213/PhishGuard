
<?php
require_once __DIR__ . '/../config/database.php';

// Initialize dashboard statistics
$totalAnalyses = 0;
$highRiskAnalyses = 0;
$mediumRiskAnalyses = 0;
$lowRiskAnalyses = 0;
$recentAnalyses = [];

try {
    // Total analyses
    $stmt = $pdo->query("
        SELECT COUNT(*) 
        FROM analyses
    ");

    $totalAnalyses = (int) $stmt->fetchColumn();

    // High and critical risk analyses
    $stmt = $pdo->query("
        SELECT COUNT(*)
        FROM analyses
        WHERE risk_level IN ('high', 'critical')
    ");

    $highRiskAnalyses = (int) $stmt->fetchColumn();
    // Medium risk analyses
$stmt = $pdo->query("
    SELECT COUNT(*)
    FROM analyses
    WHERE risk_level = 'medium'
");

$mediumRiskAnalyses = (int) $stmt->fetchColumn();

    // Low risk analyses
    $stmt = $pdo->query("
        SELECT COUNT(*)
        FROM analyses
        WHERE risk_level = 'low'
    ");

    $lowRiskAnalyses = (int) $stmt->fetchColumn();

    // Latest 5 analyses
    $stmt = $pdo->query("
        SELECT
            id,
            analysis_type,
            input_value,
            risk_score,
            risk_level,
            created_at
        FROM analyses
        ORDER BY created_at DESC
        LIMIT 5
    ");

    $recentAnalyses = $stmt->fetchAll(PDO::FETCH_ASSOC);

} catch (PDOException $e) {
    // Keep the dashboard available if a query fails.
    error_log('PhishGuard dashboard error: ' . $e->getMessage());
}

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';

?>

<main class="main-content">

    <header class="topbar">

        <div>
            <p class="eyebrow">SECURITY OVERVIEW</p>
            <h1>Dashboard</h1>
        </div>

        <div class="topbar-right">

            <div class="system-badge">
                <span class="status-dot"></span>
                System Online
            </div>

            <div class="profile-avatar">
                PG
            </div>

        </div>

    </header>

    <section class="welcome-section">

        <div>
            <h2>Welcome to PhishGuard</h2>

            <p>
                Monitor suspicious URLs, analyze threats,
                and understand potential phishing risks.
            </p>
        </div>

        <div class="welcome-icon">
            <i class="fa-solid fa-shield-halved"></i>
        </div>

    </section>

    <section class="stats-grid">

        <div class="stat-card">

            <div class="stat-top">
                <span>Total Analyses</span>
                <div class="stat-icon blue">
                    <i class="fa-solid fa-magnifying-glass-chart"></i>
                </div>
            </div>

            <h3><?= $totalAnalyses; ?></h3>
            <p class="stat-description">Analysis records</p>

        </div>

        <div class="stat-card">

            <div class="stat-top">
                <span>High Risk</span>
                <div class="stat-icon red">
                    <i class="fa-solid fa-triangle-exclamation"></i>
                </div>
            </div>

            <h3><?= $highRiskAnalyses; ?></h3>
            <p class="stat-description">High-risk findings</p>

        </div>

        <div class="stat-card">

            <div class="stat-top">
                <span>Medium Risk</span>
                <div class="stat-icon orange">
                    <i class="fa-solid fa-shield"></i>
                </div>
            </div>

            <h3><?= $mediumRiskAnalyses; ?></h3>
            <p class="stat-description">Needs further review</p>

        </div>

        <div class="stat-card">

            <div class="stat-top">
                <span>Low Risk</span>
                <div class="stat-icon green">
                    <i class="fa-solid fa-circle-check"></i>
                </div>
            </div>

            <h3><?= $lowRiskAnalyses; ?></h3>
            <p class="stat-description">Lower-risk findings</p>

        </div>

    </section>

    <section class="content-grid">

        <div class="panel analysis-panel">

            <div class="panel-heading">

                <div>
                    <h3>Quick Analysis</h3>
                    <p>Analyze a suspicious URL</p>
                </div>

                <div class="panel-icon">
                    <i class="fa-solid fa-radar"></i>
                </div>

            </div>

            <form action="/phishguard/pages/analyze-url.php" method="GET">

                <label for="url">Website URL</label>

                <div class="input-wrapper">
                    <i class="fa-solid fa-link"></i>

                    <input
                        type="text"
                        id="url"
                        name="url"
                        placeholder="https://example.com"
                        autocomplete="off"
                    >
                </div>

                <button type="submit" class="primary-button">
                    <i class="fa-solid fa-magnifying-glass"></i>
                    Analyze URL
                </button>

            </form>

            <div class="security-note">
                <i class="fa-solid fa-circle-info"></i>

                <span>
                    Analysis results are indicators, not a guarantee
                    that a website is safe or malicious.
                </span>
            </div>

        </div>

        <div class="panel activity-panel">

            <div class="panel-heading">

                <div>
                    <h3>Recent Activity</h3>
                    <p>Your latest security analyses</p>
                </div>

                <a href="/phishguard/pages/history.php" class="text-link">
                    View All
                </a>

            </div>

         
<?php if (empty($recentAnalyses)): ?>

    <div class="empty-state">
        <div class="empty-icon">
            <i class="fa-solid fa-folder-open"></i>
        </div>

        <h4>No activity yet</h4>

        <p>Your analysis history will appear here after your first scan.</p>
    </div>

<?php else: ?>

    <div class="recent-activity-list">

        <?php foreach ($recentAnalyses as $activity): ?>

            <?php
            $riskLevel = strtolower($activity['risk_level']);
            $riskClass = 'risk-' . $riskLevel;
            ?>

            <div class="recent-activity-item">

                <div class="activity-icon">
                    <i class="fa-solid fa-shield-halved"></i>
                </div>

                <div class="activity-details">

                    <h4>
                        <?= htmlspecialchars(
                            $activity['input_value'],
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                    </h4>

                    <p>
                        <?= htmlspecialchars(
                            ucfirst($activity['analysis_type']),
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                        Analysis ·
                        <?= htmlspecialchars(
                            $activity['created_at'],
                            ENT_QUOTES,
                            'UTF-8'
                        ); ?>
                    </p>

                </div>

                <div class="activity-result">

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

                    <strong>
                        <?= (int) $activity['risk_score']; ?>/100
                    </strong>

                    <a
                        href="/phishguard/pages/analysis-details.php?id=<?= (int) $activity['id']; ?>"
                        class="view-link"
                    >
                        View
                    </a>

                </div>

            </div>

        <?php endforeach; ?>

    </div>

<?php endif; ?>


        </div>

    </section>

    <section class="panel bottom-panel">

        <div class="panel-heading">

            <div>
                <h3>Phishing Intelligence</h3>
                <p>Understand common phishing indicators</p>
            </div>

        </div>

        <div class="intelligence-grid">

            <div class="intelligence-item">
                <div class="intel-icon red">
                    <i class="fa-solid fa-at"></i>
                </div>

                <div>
                    <h4>Suspicious Domains</h4>
                    <p>Look for misleading domain structures.</p>
                </div>
            </div>

            <div class="intelligence-item">
                <div class="intel-icon orange">
                    <i class="fa-solid fa-lock"></i>
                </div>

                <div>
                    <h4>Credential Requests</h4>
                    <p>Be cautious of unexpected login requests.</p>
                </div>
            </div>

            <div class="intelligence-item">
                <div class="intel-icon blue">
                    <i class="fa-solid fa-bolt"></i>
                </div>

                <div>
                    <h4>Urgent Messages</h4>
                    <p>Scammers often use urgency to pressure users.</p>
                </div>
            </div>

        </div>

    </section>

</main>

<?php require_once __DIR__ . '/../includes/footer.php'; ?>

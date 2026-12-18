
<?php
require_once __DIR__ . '/../config/database.php';

$pageTitle = 'Analysis History - PhishGuard';

$analyses = [];
$errorMessage = '';

$search = trim($_GET['q'] ?? '');
$type = $_GET['type'] ?? '';
$risk = $_GET['risk'] ?? '';

$allowedTypes = ['url', 'message'];
$allowedRisks = ['low', 'medium', 'high', 'critical'];

if (!in_array($type, $allowedTypes, true)) {
    $type = '';
}

if (!in_array($risk, $allowedRisks, true)) {
    $risk = '';
}

try {
    $sql = "
        SELECT
            id,
            analysis_type,
            input_value,
            risk_score,
            risk_level,
            created_at
        FROM analyses
        WHERE 1 = 1
    ";

    $params = [];

    // Search submitted URL or message
    if ($search !== '') {
        $sql .= " AND input_value LIKE :search ESCAPE '\\\\'";

        // Escape SQL LIKE wildcard characters
        $escapedSearch = str_replace(
            ['\\', '%', '_'],
            ['\\\\', '\\%', '\\_'],
            $search
        );

        $params['search'] = '%' . $escapedSearch . '%';
    }

    // Filter by analysis type
    if ($type !== '') {
        $sql .= " AND analysis_type = :type";
        $params['type'] = $type;
    }

    // Filter by risk level
    if ($risk !== '') {
        $sql .= " AND risk_level = :risk";
        $params['risk'] = $risk;
    }

    $sql .= " ORDER BY created_at DESC LIMIT 100";

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);

    $analyses = $stmt->fetchAll(PDO::FETCH_ASSOC);

} catch (PDOException $e) {
    $errorMessage = 'Unable to load analysis history. Please check the database connection.';
}

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';
?>

<main class="main-content">

    <div class="page-header">
        <div>
            <h1>Analysis History</h1>
            <p>Search, filter and review previous analyses.</p>
        </div>
    </div>

    <section class="panel">

        <div class="panel-header">
            <h2>Previous Analyses</h2>
            <span><?= count($analyses); ?> records</span>
        </div>

        <!-- Search and filters -->
        <form method="GET" class="history-filter-form">

            <div class="history-filter-field history-search-field">
                <label for="history-search">Search URL or input</label>

                <input
                    type="text"
                    id="history-search"
                    name="q"
                    value="<?= htmlspecialchars(
                        $search,
                        ENT_QUOTES,
                        'UTF-8'
                    ); ?>"
                    placeholder="Search for a domain or keyword..."
                >
            </div>

            <div class="history-filter-field">
                <label for="history-type">Analysis type</label>

                <select id="history-type" name="type">
                    <option value="">All types</option>

                    <option
                        value="url"
                        <?= $type === 'url' ? 'selected' : ''; ?>
                    >
                        URL
                    </option>

                    <option
                        value="message"
                        <?= $type === 'message' ? 'selected' : ''; ?>
                    >
                        Message
                    </option>
                </select>
            </div>

            <div class="history-filter-field">
                <label for="history-risk">Risk level</label>

                <select id="history-risk" name="risk">
                    <option value="">All risk levels</option>

                    <?php foreach ($allowedRisks as $riskOption): ?>
                        <option
                            value="<?= htmlspecialchars(
                                $riskOption,
                                ENT_QUOTES,
                                'UTF-8'
                            ); ?>"
                            <?= $risk === $riskOption ? 'selected' : ''; ?>
                        >
                            <?= ucfirst($riskOption); ?>
                        </option>
                    <?php endforeach; ?>

                </select>
            </div>

            <div class="history-filter-actions">
                <button type="submit" class="btn-primary">
                    Apply Filters
                </button>

                <a
                    href="/phishguard/pages/history.php"
                    class="history-clear-btn"
                >
                    Clear
                </a>
            </div>

        </form>

        <?php if ($errorMessage): ?>

            <div class="alert alert-danger">
                <?= htmlspecialchars(
                    $errorMessage,
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>
            </div>

        <?php elseif (empty($analyses)): ?>

            <div class="empty-state">
                <h3>No analyses found</h3>

                <p>
                    No records match your search or filters.
                    Try changing your search criteria.
                </p>

                <a
                    href="/phishguard/pages/history.php"
                    class="btn-primary"
                >
                    Clear Filters
                </a>
            </div>

        <?php else: ?>

            <div class="table-responsive">

                <table class="history-table">

                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Type</th>
                            <th>URL / Input</th>
                            <th>Risk Score</th>
                            <th>Risk Level</th>
                            <th>Date</th>
                            <th>Action</th>
                        </tr>
                    </thead>

                    <tbody>

                    <?php foreach ($analyses as $analysis): ?>

                        <?php
                        $riskLevel = strtolower($analysis['risk_level']);
                        $riskClass = 'risk-' . $riskLevel;
                        ?>

                        <tr>

                            <td>
                                #<?= (int) $analysis['id']; ?>
                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    ucfirst($analysis['analysis_type']),
                                    ENT_QUOTES,
                                    'UTF-8'
                                ); ?>
                            </td>

                            <td class="history-input">
                                <?= htmlspecialchars(
                                    $analysis['input_value'],
                                    ENT_QUOTES,
                                    'UTF-8'
                                ); ?>
                            </td>

                            <td>
                                <strong>
                                    <?= (int) $analysis['risk_score']; ?>/100
                                </strong>
                            </td>

                            <td>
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
                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    $analysis['created_at'],
                                    ENT_QUOTES,
                                    'UTF-8'
                                ); ?>
                            </td>

                            <td>
                                <a
                                    href="/phishguard/pages/analysis-details.php?id=<?= (int) $analysis['id']; ?>"
                                    class="view-link"
                                >
                                    View
                                </a>
                            </td>

                        </tr>

                    <?php endforeach; ?>

                    </tbody>

                </table>

            </div>

            <p class="history-note">
                Showing up to 100 matching records. Risk scores are
                heuristic indicators and do not guarantee that a URL
                is safe or malicious.
            </p>

        <?php endif; ?>

    </section>

</main>

<?php
require_once __DIR__ . '/../includes/footer.php';
?>

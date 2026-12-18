
<?php
require_once __DIR__ . '/../config/database.php';

$analyses = [];

try {
    $stmt = $pdo->query("
        SELECT id, analysis_type, input_value, risk_score,
               risk_level, created_at
        FROM analyses
        ORDER BY created_at DESC
        LIMIT 100
    ");

    $analyses = $stmt->fetchAll(PDO::FETCH_ASSOC);

} catch (PDOException $e) {
    error_log('Case correlation error: ' . $e->getMessage());
}

$urlCount = count(array_filter(
    $analyses,
    fn($item) => $item['analysis_type'] === 'url'
));

$messageCount = count(array_filter(
    $analyses,
    fn($item) => $item['analysis_type'] === 'message'
));

$analysisJson = json_encode(
    $analyses,
    JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT
);

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';
?>

<style>
.correlation-stats {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 18px;
    margin: 20px 0;
}

.correlation-stat {
    padding: 22px;
    border-radius: 12px;
    background: var(--card-bg, #151f35);
    border: 1px solid rgba(255,255,255,0.08);
}

.correlation-stat strong {
    display: block;
    font-size: 30px;
    margin-top: 10px;
}

.correlation-stat span {
    color: var(--text-secondary, #aab5c8);
}

.correlation-stat.strong {
    border-left: 4px solid #ef5350;
}

.correlation-stat.moderate {
    border-left: 4px solid #ffb74d;
}

.correlation-stat.weak {
    border-left: 4px solid #64b5f6;
}

.correlation-card {
    padding: 20px;
    margin-bottom: 16px;
    border-radius: 12px;
    background: var(--card-bg, #151f35);
    border: 1px solid rgba(255,255,255,0.08);
}

.correlation-card-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 14px;
}

.correlation-card h3 {
    margin: 0;
}

.correlation-strength {
    padding: 6px 12px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
}

.strength-strong {
    background: rgba(239,83,80,0.15);
    color: #ff7773;
}

.strength-moderate {
    background: rgba(255,183,77,0.15);
    color: #ffbd59;
}

.strength-weak {
    background: rgba(100,181,246,0.15);
    color: #75c0ff;
}

.correlation-reason {
    padding: 13px;
    margin-top: 10px;
    border-radius: 8px;
    background: rgba(255,255,255,0.035);
}

.correlation-reason p {
    margin: 7px 0;
    color: var(--text-secondary, #aab5c8);
}

.correlation-match {
    display: inline-block;
    margin: 5px 5px 0 0;
    padding: 5px 9px;
    border-radius: 5px;
    background: rgba(0,188,212,0.12);
    color: #55d8e5;
    font-size: 12px;
    overflow-wrap: anywhere;
}

.correlation-records {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin: 12px 0;
}

.correlation-records a {
    color: #55d8e5;
    text-decoration: none;
}

.correlation-records a:hover {
    text-decoration: underline;
}

.correlation-empty {
    padding: 30px 15px;
    text-align: center;
    color: var(--text-secondary, #aab5c8);
}

.correlation-note {
    margin-top: 18px;
    padding: 14px;
    border-radius: 8px;
    background: rgba(255,183,77,0.08);
    border: 1px solid rgba(255,183,77,0.2);
    color: var(--text-secondary, #aab5c8);
}

@media (max-width: 700px) {
    .correlation-stats {
        grid-template-columns: 1fr;
    }
}
</style>

<main class="main-content">

    <div class="page-header">
        <div>
            <h1>Case Correlation</h1>
            <p>
                Identify common indicators across previously analyzed
                URLs and messages.
            </p>
        </div>
    </div>

    <!-- Investigation Overview -->
    <section class="panel">
        <div class="panel-header">
            <h2>Investigation Overview</h2>
        </div>

        <p>
            PhishGuard compares previously stored analyses to identify
            potentially related phishing activity.
        </p>

        <div class="analysis-detail-grid">

            <div class="detail-item">
                <span class="detail-label">Available Analyses</span>
                <strong><?= count($analyses); ?></strong>
            </div>

            <div class="detail-item">
                <span class="detail-label">URL Analyses</span>
                <strong><?= $urlCount; ?></strong>
            </div>

            <div class="detail-item">
                <span class="detail-label">Message Analyses</span>
                <strong><?= $messageCount; ?></strong>
            </div>

        </div>
    </section>

    <!-- Correlation Results -->
    <section class="panel">

        <div class="panel-header">
            <h2>Correlation Results</h2>
            <span id="correlation-status">Loading...</span>
        </div>

        <div class="correlation-stats">

            <div class="correlation-stat strong">
                <span>Strong Correlations</span>
                <strong id="strong-count">0</strong>
            </div>

            <div class="correlation-stat moderate">
                <span>Moderate Correlations</span>
                <strong id="moderate-count">0</strong>
            </div>

            <div class="correlation-stat weak">
                <span>Weak Correlations</span>
                <strong id="weak-count">0</strong>
            </div>

        </div>

        <div id="correlation-results">
            <div class="correlation-empty">
                Loading correlation analysis...
            </div>
        </div>

        <div class="correlation-note">
            <strong>Investigation note:</strong>
            Correlations indicate similarities between records.
            They do not independently prove that two analyses belong
            to the same attacker or phishing campaign.
        </div>

    </section>

    <!-- Available Investigation Records -->
    <section class="panel">

        <div class="panel-header">
            <h2>Available Investigation Records</h2>
            <span><?= count($analyses); ?> records</span>
        </div>

        <?php if (empty($analyses)): ?>

            <div class="empty-state">
                <h3>No investigation records found</h3>
                <p>Analyze some URLs or messages to begin.</p>
            </div>

        <?php else: ?>

            <div class="table-container">

                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Type</th>
                            <th>Submitted Input</th>
                            <th>Risk Score</th>
                            <th>Risk Level</th>
                            <th>Action</th>
                        </tr>
                    </thead>

                    <tbody>

                        <?php foreach ($analyses as $item): ?>

                            <tr>
                                <td><?= (int) $item['id']; ?></td>

                                <td>
                                    <?= htmlspecialchars(
                                        ucfirst($item['analysis_type']),
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ); ?>
                                </td>

                                <td>
                                    <?= htmlspecialchars(
                                        mb_strimwidth(
                                            $item['input_value'],
                                            0,
                                            65,
                                            '...'
                                        ),
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ); ?>
                                </td>

                                <td>
                                    <?= (int) $item['risk_score']; ?>/100
                                </td>

                                <td>
                                    <span class="risk-badge risk-<?= htmlspecialchars(
                                        $item['risk_level'],
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ); ?>">
                                        <?= htmlspecialchars(
                                            ucfirst($item['risk_level']),
                                            ENT_QUOTES,
                                            'UTF-8'
                                        ); ?>
                                    </span>
                                </td>

                                <td>
                                    <a
                                        class="view-link"
                                        href="/phishguard/pages/analysis-details.php?id=<?= (int) $item['id']; ?>"
                                    >
                                        Investigate
                                    </a>
                                </td>
                            </tr>

                        <?php endforeach; ?>

                    </tbody>
                </table>

            </div>

        <?php endif; ?>

    </section>

</main>

<script>
const analysisRecords = <?= $analysisJson ?: '[]'; ?>;

const analysisMap = new Map(
    analysisRecords.map(item => [Number(item.id), item])
);

const resultsContainer =
    document.getElementById('correlation-results');

function createTextElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = text;
    return element;
}

function renderCorrelations(data) {

    document.getElementById('strong-count').textContent =
        data.correlation_summary.strong;

    document.getElementById('moderate-count').textContent =
        data.correlation_summary.moderate;

    document.getElementById('weak-count').textContent =
        data.correlation_summary.weak;

    document.getElementById('correlation-status').textContent =
        data.total_correlations + ' correlations found';

    resultsContainer.replaceChildren();

    if (!data.correlations || data.correlations.length === 0) {
        resultsContainer.appendChild(
            createTextElement(
                'div',
                'correlation-empty',
                'No correlations found. Analyze more URLs or messages to build investigation data.'
            )
        );
        return;
    }

    data.correlations.forEach(correlation => {

        const card = createTextElement('div', 'correlation-card', '');

        const header = createTextElement(
            'div',
            'correlation-card-header',
            ''
        );

        const title = createTextElement(
            'h3',
            '',
            'Analysis #' + correlation.analysis_1 +
            ' ↔ Analysis #' + correlation.analysis_2
        );

        const strength = createTextElement(
            'span',
            'correlation-strength strength-' +
            correlation.correlation_strength,
            correlation.correlation_strength + ' correlation'
        );

        header.append(title, strength);
        card.appendChild(header);

        const records = createTextElement(
            'div',
            'correlation-records',
            ''
        );

        [correlation.analysis_1, correlation.analysis_2]
            .forEach(id => {

                const record = analysisMap.get(Number(id));

                const link = document.createElement('a');
                link.href =
                    '/phishguard/pages/analysis-details.php?id=' +
                    encodeURIComponent(id);

                link.textContent = 'Investigate #' + id;

                if (record) {
                    link.textContent +=
                        ' (' + record.risk_level +
                        ', ' + record.risk_score + '/100)';
                }

                records.appendChild(link);
            });

        card.appendChild(records);

        const evidenceTitle = createTextElement(
            'strong',
            '',
            'Correlation Evidence'
        );

        card.appendChild(evidenceTitle);

        correlation.reasons.forEach(reason => {

            const reasonBox = createTextElement(
                'div',
                'correlation-reason',
                ''
            );

            reasonBox.appendChild(
                createTextElement(
                    'strong',
                    '',
                    reason.type.replaceAll('_', ' ')
                )
            );

            reasonBox.appendChild(
                createTextElement('p', '', reason.description)
            );

            if (reason.matches && reason.matches.length > 0) {

                reason.matches.forEach(match => {
                    reasonBox.appendChild(
                        createTextElement(
                            'span',
                            'correlation-match',
                            match
                        )
                    );
                });

            }

            card.appendChild(reasonBox);
        });

        resultsContainer.appendChild(card);
    });
}

fetch('/phishguard/api/correlate.php')
    .then(response => {
        if (!response.ok) {
            throw new Error('The correlation API returned an error.');
        }
        return response.json();
    })
    .then(data => {

        if (!data.success || !data.correlation_summary) {
            throw new Error('Invalid correlation response.');
        }

        renderCorrelations(data);

    })
    .catch(error => {

        document.getElementById('correlation-status').textContent =
            'Unable to load';

        resultsContainer.replaceChildren(
            createTextElement(
                'div',
                'correlation-empty',
                error.message +
                ' Please check api/correlate.php and try again.'
            )
        );

    });
</script>

<?php require_once __DIR__ . '/../includes/footer.php'; ?>

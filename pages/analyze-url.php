
<?php
$submittedUrl = trim($_GET['url'] ?? '');

require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';
?>

<main class="main-content">

    <div class="topbar">
        <div>
            <h2>URL Analyzer</h2>
            <p>Analyze suspicious links and identify potential phishing indicators.</p>
        </div>
    </div>

    <section class="panel">
        <div class="panel-header">
            <h3>Analyze a URL</h3>
            <p>Enter a website link to check for suspicious characteristics.</p>
        </div>

        <form
            action="/phishguard/api/analyze-url.php"
            method="POST"
            class="analysis-form"
        >

            <label for="url">
                Website URL
            </label>

            <input
                type="text"
                id="url"
                name="url"
                placeholder="https://example.com"
                value="<?php echo htmlspecialchars($submittedUrl, ENT_QUOTES, 'UTF-8'); ?>"
                required
                maxlength="2048"
                autocomplete="off"
            >

            <button type="submit" class="btn-primary">
                <i class="fa-solid fa-shield-halved"></i>
                Analyze URL
            </button>

        </form>

        <div class="analysis-notice">
            <i class="fa-solid fa-circle-info"></i>
            <span>
                PhishGuard analyzes the URL text and its characteristics.
                It does not open or visit the submitted website.
            </span>
        </div>
    </section>

    <section class="panel">
        <div class="panel-header">
            <h3>What will be checked?</h3>
        </div>

        <div class="intelligence-grid">

            <div class="intelligence-card">
                <i class="fa-solid fa-link"></i>
                <h4>URL Structure</h4>
                <p>Length, symbols, and unusual URL patterns.</p>
            </div>

            <div class="intelligence-card">
                <i class="fa-solid fa-globe"></i>
                <h4>Domain Analysis</h4>
                <p>IP addresses, suspicious subdomains, and domain patterns.</p>
            </div>

            <div class="intelligence-card">
                <i class="fa-solid fa-triangle-exclamation"></i>
                <h4>Phishing Indicators</h4>
                <p>Suspicious words and possible deceptive link characteristics.</p>
            </div>

        </div>
    </section>

</main>

<?php
require_once __DIR__ . '/../includes/footer.php';
?>

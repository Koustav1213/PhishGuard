
<?php
require_once __DIR__ . '/../includes/header.php';
require_once __DIR__ . '/../includes/sidebar.php';
?>

<main class="main-content">
    <div class="page-header">
        <div>
            <h1>Message Analyzer</h1>
            <p>Analyze suspicious emails and SMS messages for phishing indicators.</p>
        </div>
    </div>

    <div class="panel">
        <div class="panel-header">
            <h3><i class="fa-solid fa-envelope-open-text"></i> Analyze Message</h3>
        </div>

        <form action="/phishguard/api/analyze-message.php" method="POST">

            <div class="form-group">
                <label for="message">Paste your email or SMS message</label>

                <textarea
                    id="message"
                    name="message"
                    rows="10"
                    placeholder="Example: Your bank account will be blocked today. Click here to verify your account immediately..."
                    required
                ></textarea>

                <small>
                    Paste the complete message, including any suspicious links.
                </small>
            </div>

            <div class="form-group">
                <label for="message_type">Message Type</label>

                <select id="message_type" name="message_type" required>
                    <option value="email">Email</option>
                    <option value="sms">SMS</option>
                    <option value="other">Other</option>
                </select>
            </div>

            <div class="security-notice">
                <i class="fa-solid fa-shield-halved"></i>
                <span>
                    PhishGuard analyzes message text without opening links
                    or visiting external websites.
                </span>
            </div>

            <button type="submit" class="btn btn-primary">
                <i class="fa-solid fa-magnifying-glass"></i>
                Analyze Message
            </button>

        </form>
    </div>
</main>

<?php require_once __DIR__ . '/../includes/footer.php'; ?>

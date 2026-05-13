<?php
declare(strict_types=1);

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

const MAX_CONSOLE_LINES = 250;
const COOKIE_LIFETIME = 2592000;
const APP_BUILD = 'rcon-auth-fix-2026-05-13-0707';

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function cookie_options(int $expires): array {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    return [
        'expires' => $expires,
        'path' => '/',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ];
}

function json_response(array $payload, int $status = 200): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function require_csrf(): void {
    $token = $_POST['csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'] ?? '', (string) $token)) {
        json_response(['success' => false, 'error' => 'Invalid security token. Refresh and try again.'], 403);
    }
}

function get_credentials(): ?array {
    if (isset($_SESSION['rcon_host'], $_SESSION['rcon_port'], $_SESSION['rcon_password'])) {
        return [
            'host' => (string) $_SESSION['rcon_host'],
            'port' => (int) $_SESSION['rcon_port'],
            'password' => (string) $_SESSION['rcon_password'],
        ];
    }
    return null;
}

function append_console_log(string $direction, string $message): void {
    $_SESSION['console_log'] ??= [];
    $message = trim($message);
    $_SESSION['console_log'][] = [
        'time' => date('H:i:s'),
        'direction' => $direction,
        'message' => $message,
    ];
    if (count($_SESSION['console_log']) > MAX_CONSOLE_LINES) {
        $_SESSION['console_log'] = array_slice($_SESSION['console_log'], -MAX_CONSOLE_LINES);
    }
}

function is_dangerous_command(string $command): bool {
    $first = strtolower(strtok(trim($command), " \t\r\n") ?: '');
    return in_array($first, [
        'stop',
        'restart',
        'op',
        'deop',
        'ban',
        'ban-ip',
        'pardon',
        'pardon-ip',
        'whitelist',
        'save-off',
        'save-on',
        'reload',
    ], true);
}

function normalize_error(string $message): string {
    return trim($message) !== '' ? trim($message) : 'No response from server.';
}

function tcp_probe(string $host, int $port, int $timeout = 3): array {
    $started = microtime(true);
    $errno = 0;
    $errstr = '';
    $socket = @fsockopen($host, $port, $errno, $errstr, $timeout);
    if ($socket) {
        $local = stream_socket_get_name($socket, false) ?: '';
        $remote = stream_socket_get_name($socket, true) ?: '';
        fclose($socket);
        return [
            'success' => true,
            'latencyMs' => elapsed_ms($started),
            'local' => $local,
            'remote' => $remote,
            'error' => '',
            'errno' => 0,
        ];
    }

    return [
        'success' => false,
        'latencyMs' => elapsed_ms($started),
        'local' => '',
        'remote' => '',
        'error' => trim($errstr) !== '' ? $errstr : 'Connection failed.',
        'errno' => $errno,
    ];
}

function rcon_host_candidates(string $host): array {
    $serverAddr = $_SERVER['SERVER_ADDR'] ?? '';

    if ($host === $serverAddr || in_array($host, ['0.0.0.0', '::'], true)) {
        return array_values(array_unique(['127.0.0.1', 'localhost', $host]));
    }

    return [$host];
}

/*
 * ========================
 * RCON FUNCTIONS
 * ========================
 */

function rcon_query(string $host, int $port, string $password, string $command): array {
    $lastFailure = null;
    foreach (rcon_host_candidates($host) as $candidateHost) {
        $result = rcon_query_host($candidateHost, $port, $password, $command);
        if ($result['success']) {
            $result['hostUsed'] = $candidateHost;
            return $result;
        }
        $lastFailure = $result;
    }

    return $lastFailure ?? ['success' => false, 'body' => '', 'error' => 'Connection failed.', 'latencyMs' => 0, 'hostUsed' => $host];
}

function rcon_query_host(string $host, int $port, string $password, string $command): array {
    $started = microtime(true);
    $socket = @fsockopen($host, $port, $errno, $errstr, 3);
    if (!$socket) {
        return ['success' => false, 'body' => '', 'error' => "Cannot connect to $host:$port: $errstr ($errno)", 'latencyMs' => 0, 'hostUsed' => $host];
    }

    stream_set_timeout($socket, 3);

    $authReqId = random_int(1, 2147483647);
    rcon_sendPacket($socket, $authReqId, 3, $password);
    $authResponse = rcon_readPacket($socket);

    if (!$authResponse || (int) $authResponse['id'] === -1) {
        fclose($socket);
        return ['success' => false, 'body' => '', 'error' => "Authentication failed on $host:$port.", 'latencyMs' => elapsed_ms($started), 'hostUsed' => $host];
    }

    $cmdReqId = random_int(1, 2147483647);
    rcon_sendPacket($socket, $cmdReqId, 2, $command);
    $response = rcon_readPacket($socket);

    fclose($socket);

    return [
        'success' => (bool) $response,
        'body' => $response ? (string) $response['body'] : '',
        'error' => '',
        'latencyMs' => elapsed_ms($started),
        'hostUsed' => $host,
    ];
}

function elapsed_ms(float $started): int {
    return (int) round((microtime(true) - $started) * 1000);
}

function rcon_sendPacket($socket, int $reqId, int $type, string $payload): void {
    $packetBody = pack('V', $reqId) . pack('V', $type) . $payload . "\x00\x00";
    $packet = pack('V', strlen($packetBody)) . $packetBody;
    fwrite($socket, $packet);
}

function rcon_readPacket($socket): array|false {
    $header = fread($socket, 4);
    if ($header === false || strlen($header) !== 4) {
        return false;
    }

    $unpack = unpack('Vlength', $header);
    $length = (int) ($unpack['length'] ?? 0);
    if ($length < 10 || $length > 1460 * 10) {
        return false;
    }

    $data = '';
    while (strlen($data) < $length) {
        $chunk = fread($socket, $length - strlen($data));
        if ($chunk === false || $chunk === '') {
            break;
        }
        $data .= $chunk;
    }

    if (strlen($data) !== $length) {
        return false;
    }

    $unpacked = unpack('Vid/Vtype', $data);
    if (!$unpacked || !isset($unpacked['id'], $unpacked['type'])) {
        return false;
    }

    return [
        'id' => (int) $unpacked['id'],
        'type' => (int) $unpacked['type'],
        'body' => substr($data, 8, -2),
    ];
}

/*
 * ========================
 * SERVER OUTPUT PARSERS
 * ========================
 */

function parsePlayerList(string $response): array {
    $players = [];
    $parts = explode(':', $response, 2);
    if (count($parts) < 2) {
        return $players;
    }

    $items = preg_split("/[\r\n,]+/", $parts[1]) ?: [];
    foreach ($items as $item) {
        $item = trim($item);
        if ($item === '') {
            continue;
        }
        if (strpos($item, ':') !== false) {
            $item = preg_replace('/^.*?:\s*/', '', $item) ?? $item;
        }
        $afk = stripos($item, '[AFK]') !== false;
        $item = trim(str_ireplace('[AFK]', '', $item));
        $players[] = ['name' => $item, 'isOp' => false, 'afk' => $afk];
    }

    return $players;
}

function parseListFromResponse(string $response): array {
    $parts = explode(':', $response, 2);
    if (count($parts) < 2) {
        return [];
    }

    $items = preg_split("/[\r\n,]+/", $parts[1]) ?: [];
    return array_values(array_filter(array_map('trim', $items), static fn($item) => $item !== ''));
}

function parsePlayerCounts(string $response): array {
    $response = preg_replace('/§./', '', $response) ?? $response;
    if (preg_match('/There are (\d+) (?:of a max of|out of maximum) (\d+) players online/i', $response, $matches)) {
        return ['online' => (int) $matches[1], 'max' => (int) $matches[2]];
    }
    return ['online' => null, 'max' => null];
}

function load_status(array $credentials): array {
    $listResult = rcon_query($credentials['host'], $credentials['port'], $credentials['password'], 'list');
    if (!$listResult['success']) {
        return [
            'success' => false,
            'error' => $listResult['error'],
            'counts' => ['online' => null, 'max' => null],
            'latencyMs' => $listResult['latencyMs'],
        ];
    }

    return [
        'success' => true,
        'error' => '',
        'counts' => parsePlayerCounts($listResult['body']),
        'latencyMs' => $listResult['latencyMs'],
        'hostUsed' => $listResult['hostUsed'] ?? $credentials['host'],
    ];
}

function load_players(array $credentials): array {
    $listResult = rcon_query($credentials['host'], $credentials['port'], $credentials['password'], 'list');
    if (!$listResult['success']) {
        return ['success' => false, 'error' => $listResult['error'], 'players' => [], 'counts' => ['online' => null, 'max' => null], 'latencyMs' => $listResult['latencyMs']];
    }

    $players = parsePlayerList($listResult['body']);
    $opsResult = rcon_query($credentials['host'], $credentials['port'], $credentials['password'], 'ops');
    $ops = $opsResult['success'] ? parseListFromResponse($opsResult['body']) : [];

    foreach ($players as &$player) {
        $plainName = preg_replace('/§./', '', $player['name']) ?? $player['name'];
        foreach ($ops as $op) {
            if (strcasecmp($plainName, trim($op)) === 0) {
                $player['isOp'] = true;
                break;
            }
        }
    }

    return [
        'success' => true,
        'players' => $players,
        'counts' => parsePlayerCounts($listResult['body']),
        'latencyMs' => $listResult['latencyMs'],
        'opsWarning' => $opsResult['success'] ? '' : $opsResult['error'],
    ];
}

/*
 * ========================
 * AJAX ACTIONS
 * ========================
 */

if (isset($_GET['action'])) {
    $action = (string) $_GET['action'];

    if ($action === 'logout') {
        require_csrf();
        unset($_SESSION['rcon_host'], $_SESSION['rcon_port'], $_SESSION['rcon_password'], $_SESSION['console_log']);
        setcookie('rcon_host', '', cookie_options(time() - 3600));
        setcookie('rcon_port', '', cookie_options(time() - 3600));
        json_response(['success' => true]);
    }

    $credentials = get_credentials();
    if (!$credentials) {
        json_response(['success' => false, 'error' => 'Not logged in.'], 401);
    }

    switch ($action) {
        case 'command':
            require_csrf();
            $cmd = trim((string) ($_POST['cmd'] ?? ''));
            if ($cmd === '') {
                json_response(['success' => false, 'error' => 'Command is empty.'], 422);
            }
            if (is_dangerous_command($cmd) && ($_POST['confirmDangerous'] ?? '') !== '1') {
                json_response(['success' => false, 'error' => 'This command needs confirmation.', 'requiresConfirmation' => true], 409);
            }

            append_console_log('input', $cmd);
            $result = rcon_query($credentials['host'], $credentials['port'], $credentials['password'], $cmd);
            append_console_log($result['success'] ? 'output' : 'error', $result['success'] ? $result['body'] : $result['error']);

            json_response([
                'success' => $result['success'],
                'data' => [
                    'result' => $result['body'],
                    'latencyMs' => $result['latencyMs'],
                ],
                'error' => $result['success'] ? '' : normalize_error($result['error']),
            ]);

        case 'getPlayers':
            $payload = load_players($credentials);
            if (isset($_GET['test'])) {
                $payload['players'][] = ['name' => 'TestPlayer', 'isOp' => false, 'afk' => false];
            }
            json_response(['success' => $payload['success'], 'data' => $payload, 'error' => $payload['success'] ? '' : $payload['error']]);

        case 'getStatus':
            $payload = load_status($credentials);
            json_response([
                'success' => $payload['success'],
                'data' => [
                    'host' => $credentials['host'],
                    'port' => $credentials['port'],
                    'online' => $payload['counts']['online'],
                    'max' => $payload['counts']['max'],
                    'latencyMs' => $payload['latencyMs'],
                    'checkedAt' => date('H:i:s'),
                    'build' => APP_BUILD,
                    'hostUsed' => $payload['hostUsed'] ?? $credentials['host'],
                ],
                'error' => $payload['success'] ? '' : $payload['error'],
            ]);

        case 'getConsole':
            json_response(['success' => true, 'data' => ['console' => $_SESSION['console_log'] ?? []]]);

        case 'diagnostics':
            $probes = [];
            foreach (rcon_host_candidates($credentials['host']) as $candidateHost) {
                $probes[$candidateHost] = tcp_probe($candidateHost, $credentials['port']);
            }
            json_response([
                'success' => true,
                'data' => [
                    'build' => APP_BUILD,
                    'target' => $credentials['host'] . ':' . $credentials['port'],
                    'tcpProbes' => $probes,
                    'phpVersion' => PHP_VERSION,
                    'sapi' => PHP_SAPI,
                    'hostname' => gethostname() ?: '',
                    'serverAddr' => $_SERVER['SERVER_ADDR'] ?? '',
                    'serverName' => $_SERVER['SERVER_NAME'] ?? '',
                    'documentRoot' => $_SERVER['DOCUMENT_ROOT'] ?? '',
                    'scriptFilename' => $_SERVER['SCRIPT_FILENAME'] ?? __FILE__,
                    'checkedAt' => date('H:i:s'),
                ],
            ]);

        case 'clearConsole':
            require_csrf();
            $_SESSION['console_log'] = [];
            json_response(['success' => true]);

        default:
            json_response(['success' => false, 'error' => 'Unknown action.'], 404);
    }
}

/*
 * ========================
 * LOGIN SUBMISSION
 * ========================
 */

if (isset($_POST['login'])) {
    require_csrf();

    $host = trim((string) ($_POST['host'] ?? ''));
    $port = (int) ($_POST['port'] ?? 0);
    $password = (string) ($_POST['password'] ?? '');

    if ($host === '' || $port < 1 || $port > 65535 || $password === '') {
        $_SESSION['login_error'] = 'Enter a valid host, port and RCON password.';
        header('Location: ' . $_SERVER['PHP_SELF']);
        exit;
    }

    $_SESSION['rcon_host'] = $host;
    $_SESSION['rcon_port'] = $port;
    $_SESSION['rcon_password'] = $password;
    $_SESSION['console_log'] = [];

    setcookie('rcon_host', $host, cookie_options(time() + COOKIE_LIFETIME));
    setcookie('rcon_port', (string) $port, cookie_options(time() + COOKIE_LIFETIME));

    header('Location: ' . $_SERVER['PHP_SELF']);
    exit;
}

$credentials = get_credentials();
$csrfToken = (string) $_SESSION['csrf_token'];
$loginError = $_SESSION['login_error'] ?? '';
unset($_SESSION['login_error']);

if (!$credentials) {
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Minecraft RCON Client - Login</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
  <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap" rel="stylesheet">
  <style>
    * { box-sizing: border-box; }
    html, body { height: 100%; }
    body {
      background: #171717;
      color: #e7e7e7;
      font-family: 'Roboto', sans-serif;
      margin: 0;
      padding: 0 20px;
      display: grid;
      place-items: center;
    }
    .login-container {
      width: min(420px, 100%);
      padding: 28px;
      background: #252525;
      border: 1px solid #3a3a3a;
      border-radius: 8px;
      box-shadow: 0 18px 60px rgba(0,0,0,0.35);
    }
    h1 { margin: 0 0 20px; text-align: center; font-size: 1.45rem; }
    label { display: block; font-weight: 700; margin-top: 14px; }
    input, select {
      width: 100%;
      padding: 12px;
      margin-top: 6px;
      border: 1px solid #444;
      border-radius: 6px;
      background: #111;
      color: #fff;
      font: inherit;
    }
    .button {
      width: 100%;
      padding: 12px;
      background: #ff8800;
      border: 0;
      border-radius: 6px;
      color: #fff;
      font-weight: bold;
      cursor: pointer;
      margin-top: 18px;
    }
    .button:hover { background: #ffaa00; }
    .error {
      background: #4b1f1f;
      border: 1px solid #934444;
      color: #ffd6d6;
      padding: 10px;
      border-radius: 6px;
      margin-bottom: 16px;
    }
    .hint { color: #a9a9a9; font-size: 0.9rem; margin-top: 12px; text-align: center; }
  </style>
</head>
<body>
  <main class="login-container">
    <h1>Log in to your RCON Server</h1>
    <?php if ($loginError): ?>
      <div class="error"><?php echo htmlspecialchars((string) $loginError, ENT_QUOTES, 'UTF-8'); ?></div>
    <?php endif; ?>
    <form method="post" action="" id="loginForm">
      <input type="hidden" name="csrf" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
      <label for="profileSelect">Saved server</label>
      <select id="profileSelect">
        <option value="">Manual entry</option>
      </select>
      <label for="host">Server IP / Host</label>
      <input id="host" type="text" name="host" value="<?php echo htmlspecialchars((string) ($_COOKIE['rcon_host'] ?? ''), ENT_QUOTES, 'UTF-8'); ?>" required>
      <label for="port">RCON Port</label>
      <input id="port" type="number" name="port" value="<?php echo htmlspecialchars((string) ($_COOKIE['rcon_port'] ?? '25575'), ENT_QUOTES, 'UTF-8'); ?>" min="1" max="65535" required>
      <label for="password">RCON Password</label>
      <input id="password" type="password" name="password" autocomplete="current-password" required>
      <input type="submit" name="login" value="Log in" class="button">
    </form>
    <p class="hint">Host and port can be remembered locally. The RCON password stays in this PHP session.</p>
  </main>
  <script>
    const profileKey = 'rconServerProfiles';
    const select = document.getElementById('profileSelect');
    const hostInput = document.getElementById('host');
    const portInput = document.getElementById('port');
    const profiles = JSON.parse(localStorage.getItem(profileKey) || '[]');

    profiles.forEach((profile, index) => {
      const option = document.createElement('option');
      option.value = String(index);
      option.textContent = `${profile.host}:${profile.port}`;
      select.appendChild(option);
    });

    select.addEventListener('change', () => {
      const profile = profiles[Number(select.value)];
      if (profile) {
        hostInput.value = profile.host;
        portInput.value = profile.port;
      }
    });

    document.getElementById('loginForm').addEventListener('submit', () => {
      const host = hostInput.value.trim();
      const port = portInput.value.trim();
      if (!host || !port) return;
      const next = profiles.filter(profile => !(profile.host === host && String(profile.port) === port));
      next.unshift({host, port});
      localStorage.setItem(profileKey, JSON.stringify(next.slice(0, 8)));
    });
  </script>
</body>
</html>
    <?php
    exit;
}

$hostForDisplay = htmlspecialchars($credentials['host'], ENT_QUOTES, 'UTF-8');
$portForDisplay = htmlspecialchars((string) $credentials['port'], ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Minecraft RCON Client</title>
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
  <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap" rel="stylesheet">
  <style>
    * { box-sizing: border-box; }
    html, body { min-height: 100%; }
    body {
      background: #171717;
      color: #e7e7e7;
      font-family: 'Roboto', sans-serif;
      margin: 0;
      padding: 0 12px;
    }
    button, input, select { font: inherit; }
    button {
      border: 0;
      border-radius: 6px;
      cursor: pointer;
      font-weight: 700;
    }
    .container {
      width: min(1180px, 100%);
      min-height: 100vh;
      margin: 0 auto;
      padding: 24px 0 30px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .topbar {
      display: flex;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
    }
    h1 { margin: 0; font-size: clamp(1.4rem, 2.4vw, 2rem); }
    h2 { margin: 0 0 10px; font-size: 1rem; }
    .connected { color: #bdbdbd; margin: 4px 0 0; }
    .logout {
      background: #d64c4c;
      color: #fff;
      padding: 10px 14px;
    }
    .logout:hover { background: #ef6262; }
    .status-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(120px, 1fr));
      gap: 10px;
    }
    .stat, .panel {
      background: #252525;
      border: 1px solid #3a3a3a;
      border-radius: 8px;
    }
    .stat { padding: 12px; }
    .stat-label { display: block; color: #aaa; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0; }
    .stat-value { display: block; margin-top: 4px; font-size: 1.2rem; font-weight: 700; min-height: 1.4em; }
    .panel { padding: 12px; }
    .toolbar {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }
    .toolbar button, .player-actions button {
      background: #454545;
      color: #fff;
      padding: 8px 10px;
    }
    .toolbar button:hover, .player-actions button:hover { background: #5b5b5b; }
    .toolbar .danger, .player-actions .danger { background: #8f3d3d; }
    .toolbar .danger:hover, .player-actions .danger:hover { background: #aa4a4a; }
    #players {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 8px;
    }
    .player-card {
      background: #1f1f1f;
      border: 1px solid #363636;
      border-radius: 8px;
      padding: 10px;
      display: grid;
      gap: 10px;
    }
    .player-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .player-name { font-weight: 700; min-width: 0; overflow-wrap: anywhere; }
    .badge {
      background: #3d5f48;
      color: #dff8e5;
      border-radius: 999px;
      padding: 2px 8px;
      font-size: 0.78rem;
      font-weight: 700;
    }
    .badge.afk { background: #484848; color: #ddd; }
    .player-actions { display: flex; flex-wrap: wrap; gap: 6px; }
    #consoleSection {
      flex: 1;
      min-height: 320px;
      display: flex;
      flex-direction: column;
      position: relative;
    }
    .console-tools {
      display: flex;
      justify-content: space-between;
      gap: 8px;
      align-items: center;
      margin-bottom: 8px;
      flex-wrap: wrap;
    }
    .console-filter {
      min-width: 220px;
      padding: 9px 10px;
      border: 1px solid #444;
      background: #111;
      color: #fff;
      border-radius: 6px;
    }
    .console-container {
      flex: 1;
      min-height: 260px;
      background: #050505;
      color: #fff;
      padding: 10px;
      overflow-y: auto;
      border: 1px solid #333;
      border-radius: 8px;
      font-family: 'Courier New', monospace;
      font-size: 0.92rem;
      line-height: 1.35;
      white-space: pre-wrap;
    }
    .console-line { padding: 2px 0; overflow-wrap: anywhere; }
    .console-line.error { color: #ff9d9d; }
    .console-line.input { color: #ffd18a; }
    .command-container {
      display: flex;
      gap: 10px;
      margin-top: 10px;
      position: sticky;
      bottom: 0;
      background: #171717;
      padding: 10px 0;
    }
    #commandInput {
      flex: 1;
      min-width: 0;
      padding: 11px;
      border: 1px solid #444;
      border-radius: 6px;
      background: #111;
      color: #fff;
    }
    #sendCommandBtn {
      padding: 11px 18px;
      background: #ff8800;
      color: #fff;
    }
    #sendCommandBtn:hover { background: #ffaa00; }
    #consoleSection.fullscreen {
      position: fixed;
      inset: 0;
      z-index: 1000;
      background: #171717;
      padding: calc(18px + env(safe-area-inset-top, 0px)) 18px calc(18px + env(safe-area-inset-bottom, 0px));
    }
    .notice {
      color: #cfcfcf;
      font-size: 0.92rem;
      min-height: 1.2em;
    }
    #addToHomeScreenBanner {
      display: none;
      position: fixed;
      bottom: calc(20px + env(safe-area-inset-bottom, 0px));
      left: 50%;
      transform: translateX(-50%);
      background-color: #ffb347;
      color: #fff;
      padding: 15px 20px;
      font-size: 16px;
      text-align: center;
      border-radius: 8px;
      z-index: 3000;
      max-width: 90%;
      box-shadow: 0 16px 40px rgba(0,0,0,0.35);
    }
    #addToHomeScreenBanner button {
      background: rgba(0,0,0,0.2);
      color: #fff;
      padding: 8px 10px;
      margin-top: 10px;
    }
    @media (max-width: 720px) {
      .container { padding-top: 14px; }
      .status-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .command-container { gap: 6px; }
      #sendCommandBtn { padding: 11px 12px; }
      .console-filter { min-width: 100%; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div>
        <h1>Minecraft RCON Client</h1>
        <p class="connected">Connected to <?php echo $hostForDisplay; ?>:<?php echo $portForDisplay; ?></p>
      </div>
      <button class="logout" id="logoutBtn">Log out</button>
    </header>

    <section class="status-grid" aria-label="Server status">
      <div class="stat"><span class="stat-label">Players</span><span class="stat-value" id="statPlayers">-</span></div>
      <div class="stat"><span class="stat-label">Latency</span><span class="stat-value" id="statLatency">-</span></div>
      <div class="stat"><span class="stat-label">Status</span><span class="stat-value" id="statStatus">Checking</span></div>
      <div class="stat"><span class="stat-label">Last check</span><span class="stat-value" id="statChecked">-</span></div>
    </section>
    <div class="notice" id="statusNotice">Checking server status...</div>

    <section class="panel">
      <h2>Command Presets</h2>
      <div class="toolbar" id="presetToolbar"></div>
    </section>

    <section class="panel" id="playersSection">
      <div class="topbar">
        <h2>Online Players</h2>
        <button id="togglePlayersBtn">Toggle</button>
      </div>
      <div id="players"></div>
      <div class="notice" id="playersNotice"></div>
    </section>

    <section class="panel" id="consoleSection">
      <div class="console-tools">
        <h2>Console</h2>
        <input class="console-filter" id="consoleFilter" type="search" placeholder="Filter console...">
        <div class="toolbar">
          <button id="pauseConsoleBtn">Pause</button>
          <button id="copyConsoleBtn">Copy</button>
          <button id="clearConsoleBtn" class="danger">Clear</button>
          <button id="fullscreenToggleBtn">Fullscreen</button>
        </div>
      </div>
      <div class="console-container" id="consoleContainer">
        <div id="console"></div>
      </div>
      <div class="command-container">
        <input type="text" id="commandInput" placeholder="Enter command..." autocomplete="off">
        <button id="sendCommandBtn">Send</button>
      </div>
      <div class="notice" id="commandNotice"></div>
    </section>
  </div>

  <div id="addToHomeScreenBanner">
    <p>To add this site to your Home Screen as an App, tap the share icon and select "Add to Home Screen".</p>
    <button id="dismissBanner">Close</button>
  </div>

  <script>
    const csrfToken = <?php echo json_encode($csrfToken); ?>;
    const dangerousCommands = new Set(['stop', 'restart', 'op', 'deop', 'ban', 'ban-ip', 'pardon', 'pardon-ip', 'whitelist', 'save-off', 'save-on', 'reload']);
    const commandHistoryKey = 'rconCommandHistory';
    const presets = [
      {label: 'Say Restart 5m', command: 'say Server restart in 5 minutes'},
      {label: 'Save All', command: 'save-all'},
      {label: 'Day', command: 'time set day'},
      {label: 'Clear Weather', command: 'weather clear'},
      {label: 'List', command: 'list'},
      {label: 'Stop', command: 'stop', danger: true}
    ];

    let commandHistory = JSON.parse(localStorage.getItem(commandHistoryKey) || '[]');
    let historyIndex = commandHistory.length;
    let consolePaused = false;
    let lastConsoleEntries = [];

    function postForm(action, fields = {}) {
      const body = new URLSearchParams({csrf: csrfToken, ...fields});
      return fetch(`?action=${action}`, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body
      }).then(readJson);
    }

    function readJson(response) {
      return response.json().then(data => {
        if (!response.ok && !data.error) data.error = `Request failed (${response.status})`;
        return data;
      });
    }

    function firstCommandWord(command) {
      return command.trim().split(/\s+/)[0].toLowerCase();
    }

    function needsDangerConfirmation(command) {
      return dangerousCommands.has(firstCommandWord(command));
    }

    function setNotice(message, isError = false) {
      const notice = document.getElementById('commandNotice');
      notice.textContent = message || '';
      notice.style.color = isError ? '#ff9d9d' : '#cfcfcf';
    }

    function saveCommand(command) {
      commandHistory = commandHistory.filter(item => item !== command);
      commandHistory.push(command);
      commandHistory = commandHistory.slice(-60);
      historyIndex = commandHistory.length;
      localStorage.setItem(commandHistoryKey, JSON.stringify(commandHistory));
    }

    function sendCommand(command, forceConfirmed = false) {
      const cmd = command.trim();
      if (!cmd) return Promise.resolve();
      if (!forceConfirmed && needsDangerConfirmation(cmd)) {
        if (!confirm(`Run dangerous command?\n\n${cmd}`)) return Promise.resolve();
        forceConfirmed = true;
      }
      saveCommand(cmd);
      setNotice('Sending command...');
      return postForm('command', {cmd, confirmDangerous: forceConfirmed ? '1' : '0'})
        .then(data => {
          if (data.requiresConfirmation) {
            if (confirm(`Run dangerous command?\n\n${cmd}`)) {
              return sendCommand(cmd, true);
            }
            return null;
          }
          if (!data.success) {
            setNotice(data.error || 'Command failed.', true);
            return null;
          }
          setNotice(`Command completed in ${data.data.latencyMs} ms.`);
          fetchConsole(true);
          fetchPlayers();
          fetchStatus();
          return data;
        })
        .catch(error => setNotice(error.message, true));
    }

    function appendColoredText(parent, text) {
      const colorMap = {
        '0': '#000000', '1': '#0000AA', '2': '#00AA00', '3': '#00AAAA',
        '4': '#AA0000', '5': '#AA00AA', '6': '#FFAA00', '7': '#AAAAAA',
        '8': '#555555', '9': '#5555FF', 'a': '#55FF55', 'b': '#55FFFF',
        'c': '#FF5555', 'd': '#FF55FF', 'e': '#FFFF55', 'f': '#FFFFFF',
        'r': '#FFFFFF'
      };
      let active = document.createElement('span');
      active.style.color = '#fff';
      parent.appendChild(active);
      String(text).split('§').forEach((segment, index) => {
        if (index === 0) {
          active.appendChild(document.createTextNode(segment));
          return;
        }
        const code = segment.charAt(0).toLowerCase();
        active = document.createElement('span');
        active.style.color = colorMap[code] || '#fff';
        active.appendChild(document.createTextNode(segment.substring(1)));
        parent.appendChild(active);
      });
    }

    function stripColorCodes(text) {
      return String(text).replace(/§./g, '');
    }

    function fetchStatus() {
      fetch('?action=getStatus')
        .then(readJson)
        .then(data => {
          const statusEl = document.getElementById('statStatus');
          const checkedEl = document.getElementById('statChecked');
          const latencyEl = document.getElementById('statLatency');
          const playersEl = document.getElementById('statPlayers');
          const statusNotice = document.getElementById('statusNotice');
          statusEl.textContent = data.success ? 'Online' : 'Offline';
          statusEl.title = data.error || '';
          document.getElementById('statChecked').textContent = data.data?.checkedAt || '-';
          document.getElementById('statLatency').textContent = data.data?.latencyMs ? `${data.data.latencyMs} ms` : '-';
          if (data.success) {
            const online = data.data.online ?? '?';
            const max = data.data.max ?? '?';
            playersEl.textContent = `${online}/${max}`;
            statusNotice.textContent = `Status OK · ${online}/${max} · ${data.data.latencyMs} ms · via ${data.data.hostUsed || 'unknown host'} · ${data.data.checkedAt}`;
            statusNotice.style.color = '#cfcfcf';
          } else {
            playersEl.textContent = '-';
            latencyEl.textContent = '-';
            checkedEl.textContent = data.data?.checkedAt || 'Error';
            const message = data.error || 'Status check failed.';
            statusNotice.textContent = `Status API error: ${message}`;
            statusNotice.style.color = '#ff9d9d';
            setNotice(message, true);
          }
        })
        .catch(error => {
          document.getElementById('statStatus').textContent = 'Error';
          document.getElementById('statStatus').title = error.message;
          document.getElementById('statChecked').textContent = 'Fetch failed';
          const statusNotice = document.getElementById('statusNotice');
          statusNotice.textContent = `Status fetch failed: ${error.message}`;
          statusNotice.style.color = '#ff9d9d';
          setNotice(`Status fetch failed: ${error.message}`, true);
        });
    }

    function fetchPlayers() {
      fetch('?action=getPlayers' + (window.location.search.includes('test') ? '&test=1' : ''))
        .then(readJson)
        .then(data => {
          const playersDiv = document.getElementById('players');
          const notice = document.getElementById('playersNotice');
          playersDiv.textContent = '';
          notice.textContent = '';

          if (!data.success) {
            notice.textContent = data.error || 'Could not load players.';
            return;
          }

          if (!data.data.players.length) {
            notice.textContent = 'No players online.';
          }

          data.data.players.forEach(player => {
            const cleanName = stripColorCodes(player.name).trim();
            const card = document.createElement('div');
            card.className = 'player-card';

            const header = document.createElement('div');
            header.className = 'player-header';
            const nameDiv = document.createElement('div');
            nameDiv.className = 'player-name';
            appendColoredText(nameDiv, player.name);
            header.appendChild(nameDiv);

            const badges = document.createElement('div');
            if (player.isOp) {
              const opBadge = document.createElement('span');
              opBadge.className = 'badge';
              opBadge.textContent = 'OP';
              badges.appendChild(opBadge);
            }
            if (player.afk) {
              const afkBadge = document.createElement('span');
              afkBadge.className = 'badge afk';
              afkBadge.textContent = 'AFK';
              badges.appendChild(afkBadge);
            }
            header.appendChild(badges);
            card.appendChild(header);

            const actions = document.createElement('div');
            actions.className = 'player-actions';
            addPlayerButton(actions, 'Msg', () => {
              const message = prompt(`Message to ${cleanName}:`);
              if (message) sendCommand(`tell ${cleanName} ${message}`);
            });
            addPlayerButton(actions, 'Kick', () => {
              const reason = prompt(`Kick reason for ${cleanName}:`);
              if (reason) sendCommand(`kick ${cleanName} ${reason}`, true);
            }, true);
            addPlayerButton(actions, 'Ban', () => {
              const reason = prompt(`Ban reason for ${cleanName}:`);
              if (reason) sendCommand(`ban ${cleanName} ${reason}`, true);
            }, true);
            addPlayerButton(actions, player.isOp ? 'Deop' : 'Op', () => sendCommand(`${player.isOp ? 'deop' : 'op'} ${cleanName}`, true), true);
            addPlayerButton(actions, 'Whitelist', () => sendCommand(`whitelist add ${cleanName}`, true));
            addPlayerButton(actions, 'TP', () => {
              const target = prompt(`Teleport ${cleanName} to player:`);
              if (target) sendCommand(`tp ${cleanName} ${target}`);
            });

            card.appendChild(actions);
            playersDiv.appendChild(card);
          });
        });
    }

    function addPlayerButton(parent, label, handler, danger = false) {
      const button = document.createElement('button');
      button.textContent = label;
      if (danger) button.className = 'danger';
      button.addEventListener('click', handler);
      parent.appendChild(button);
    }

    function fetchConsole(force = false) {
      if (consolePaused && !force) return;
      fetch('?action=getConsole')
        .then(readJson)
        .then(data => {
          lastConsoleEntries = data.data.console || [];
          renderConsole();
        });
    }

    function renderConsole() {
      const consoleDiv = document.getElementById('console');
      const filter = document.getElementById('consoleFilter').value.toLowerCase();
      const container = document.getElementById('consoleContainer');
      consoleDiv.textContent = '';

      lastConsoleEntries.forEach(entry => {
        const message = `${entry.message || ''}`;
        const lineText = `[${entry.time}] ${entry.direction === 'input' ? '>' : '<'} ${message}`;
        if (filter && !lineText.toLowerCase().includes(filter)) return;

        lineText.split(/\r?\n/).forEach((line, index) => {
          if (!line) return;
          const lineDiv = document.createElement('div');
          lineDiv.className = `console-line ${entry.direction || ''}`;
          appendColoredText(lineDiv, index === 0 ? line : `[${entry.time}] < ${line}`);
          consoleDiv.appendChild(lineDiv);
        });
      });

      container.scrollTop = container.scrollHeight;
    }

    function renderPresets() {
      const toolbar = document.getElementById('presetToolbar');
      presets.forEach(preset => {
        const button = document.createElement('button');
        button.textContent = preset.label;
        if (preset.danger) button.className = 'danger';
        button.addEventListener('click', () => sendCommand(preset.command));
        toolbar.appendChild(button);
      });
    }

    document.getElementById('logoutBtn').addEventListener('click', () => {
      postForm('logout').then(() => location.reload());
    });

    document.getElementById('togglePlayersBtn').addEventListener('click', () => {
      const playersDiv = document.getElementById('players');
      playersDiv.style.display = playersDiv.style.display === 'none' ? 'grid' : 'none';
    });

    document.getElementById('sendCommandBtn').addEventListener('click', () => {
      const input = document.getElementById('commandInput');
      sendCommand(input.value).then(() => input.value = '');
    });

    document.getElementById('commandInput').addEventListener('keydown', event => {
      const input = event.currentTarget;
      if (event.key === 'Enter') {
        document.getElementById('sendCommandBtn').click();
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        historyIndex = Math.max(0, historyIndex - 1);
        input.value = commandHistory[historyIndex] || input.value;
      }
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        historyIndex = Math.min(commandHistory.length, historyIndex + 1);
        input.value = commandHistory[historyIndex] || '';
      }
    });

    document.getElementById('fullscreenToggleBtn').addEventListener('click', event => {
      const section = document.getElementById('consoleSection');
      section.classList.toggle('fullscreen');
      event.currentTarget.textContent = section.classList.contains('fullscreen') ? 'Exit Fullscreen' : 'Fullscreen';
    });

    document.getElementById('pauseConsoleBtn').addEventListener('click', event => {
      consolePaused = !consolePaused;
      event.currentTarget.textContent = consolePaused ? 'Resume' : 'Pause';
      if (!consolePaused) fetchConsole(true);
    });

    document.getElementById('copyConsoleBtn').addEventListener('click', () => {
      const text = lastConsoleEntries.map(entry => `[${entry.time}] ${entry.direction === 'input' ? '>' : '<'} ${entry.message}`).join('\n');
      navigator.clipboard?.writeText(text);
      setNotice('Console copied.');
    });

    document.getElementById('clearConsoleBtn').addEventListener('click', () => {
      if (!confirm('Clear the visible console log?')) return;
      postForm('clearConsole').then(() => fetchConsole(true));
    });

    document.getElementById('consoleFilter').addEventListener('input', renderConsole);

    document.addEventListener('DOMContentLoaded', () => {
      if (window.navigator.standalone) {
        document.body.classList.add('standalone');
      }
      const isIos = /iphone|ipad|ipod/i.test(window.navigator.userAgent);
      const isInStandaloneMode = ('standalone' in window.navigator) && window.navigator.standalone;
      if (isIos && !isInStandaloneMode && !localStorage.getItem('addToHomeScreenDismissed')) {
        setTimeout(() => {
          document.getElementById('addToHomeScreenBanner').style.display = 'block';
        }, 5000);
      }
      document.getElementById('dismissBanner').addEventListener('click', () => {
        document.getElementById('addToHomeScreenBanner').style.display = 'none';
        localStorage.setItem('addToHomeScreenDismissed', 'true');
      });
    });

    renderPresets();
    fetchStatus();
    fetchConsole(true);
    setTimeout(fetchPlayers, 1200);
    setInterval(fetchStatus, 30000);
    setInterval(fetchPlayers, 10000);
    setInterval(fetchConsole, 3000);
  </script>
</body>
</html>

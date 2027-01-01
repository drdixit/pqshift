<?php
function sign_webhook(string $payload, string $secret): string {
    return hash_hmac('sha256', $payload, $secret);
}

#!/usr/bin/env node

/**
 * Noble ML-KEM Bridge for the KnishIO Python SDK
 *
 * This Node.js script provides a bridge between Python and the JavaScript
 * @noble/post-quantum library, ensuring 100% compatibility with the
 * JavaScript SDK's ML-KEM implementation.
 *
 * Usage (the SDK's form): one JSON request on stdin, so seeds and secret keys never appear in
 * the process arguments that other local users can read with ps or /proc/<pid>/cmdline:
 *   echo '{"command":"keygen","args":["<seedHex>","1024"]}' | node noble-mlkem-bridge.js
 *   {"command":"encaps","args":["<publicKeyBase64>"]}
 *   {"command":"decaps","args":["<ciphertextBase64>","<secretKeyBase64>"]}
 *   {"command":"mldsa-sign","args":["<seedHex>","<messageBase64>","<rndHex>","<contextBase64>"]}
 *     -> {"signature":"<base64>"} (ML-DSA-87 under the key of the 32-byte seed, signing randomness
 *     rndHex (64 zeros for the FIPS 204 deterministic variant), context '' for the empty context)
 * The same commands are accepted as arguments (node noble-mlkem-bridge.js encaps <publicKeyBase64>)
 * for manual use with public inputs only.
 */

import { readFileSync } from 'node:fs';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

/**
 * Convert hex string to Uint8Array
 */
function hexToBytes(hex) {
  if (hex.length % 2 !== 0) {
    throw new Error('Hex string must have even length');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

/**
 * Convert Uint8Array to hex string
 */
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Convert Uint8Array to base64
 */
function bytesToBase64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

/**
 * Convert base64 to Uint8Array
 */
function base64ToBytes(base64) {
  return new Uint8Array(Buffer.from(base64, 'base64'));
}

/**
 * Generate an ML-KEM key pair from seed (deterministic)
 */
function keygen(seedHex, paramSet = '1024') {
  if (seedHex.length !== 128) {
    throw new Error('Seed must be exactly 128 hex characters (64 bytes)');
  }

  const seed = hexToBytes(seedHex);
  const engine = String(paramSet) === '768' ? ml_kem768 : ml_kem1024;
  const { publicKey, secretKey } = engine.keygen(seed);

  return {
    publicKey: bytesToBase64(publicKey),
    secretKey: bytesToBase64(secretKey)
  };
}

/**
 * Encapsulate - generate shared secret and ciphertext from public key
 */
function encaps(publicKeyBase64) {
  const publicKey = base64ToBytes(publicKeyBase64);
  let engine;
  if (publicKey.length === 1568) {
    engine = ml_kem1024;
  } else if (publicKey.length === 1184) {
    engine = ml_kem768;
  } else {
    throw new Error(`Unexpected public key length: ${publicKey.length}`);
  }
  const { cipherText, sharedSecret } = engine.encapsulate(publicKey);

  return {
    ciphertext: bytesToBase64(cipherText),
    sharedSecret: bytesToBase64(sharedSecret)
  };
}

/**
 * Decapsulate - recover shared secret from ciphertext using secret key
 */
function decaps(ciphertextBase64, secretKeyBase64) {
  const cipherText = base64ToBytes(ciphertextBase64);
  const secretKey = base64ToBytes(secretKeyBase64);
  let engine;
  if (cipherText.length === 1568 && secretKey.length === 3168) {
    engine = ml_kem1024;
  } else if (cipherText.length === 1088 && secretKey.length === 2400) {
    engine = ml_kem768;
  } else {
    throw new Error(`Unexpected ciphertext (${cipherText.length}) or secretKey (${secretKey.length}) length`);
  }

  const sharedSecret = engine.decapsulate(cipherText, secretKey);

  return {
    sharedSecret: bytesToBase64(sharedSecret)
  };
}

/**
 * ML-DSA-87 signature under the key derived from a 32-byte seed with the given signing randomness
 */
function mldsaSign(seedHex, messageBase64, rndHex, contextBase64) {
  if (seedHex.length !== 64) {
    throw new Error('ML-DSA seed must be exactly 64 hex characters (32 bytes)');
  }
  if (rndHex.length !== 64) {
    throw new Error('ML-DSA rnd must be exactly 64 hex characters (32 bytes)');
  }
  const context = base64ToBytes(contextBase64);
  if (context.length > 255) {
    throw new Error('ML-DSA context must be at most 255 bytes');
  }
  const { secretKey } = ml_dsa87.keygen(hexToBytes(seedHex));
  try {
    const signature = ml_dsa87.sign(base64ToBytes(messageBase64), secretKey, { extraEntropy: hexToBytes(rndHex), context });
    return { signature: bytesToBase64(signature) };
  } finally {
    secretKey.fill(0);
  }
}

/**
 * The request: the command line when it names a command, otherwise one JSON object on stdin
 */
function readRequest() {
  const argv = process.argv.slice(2);
  if (argv.length > 0) {
    return { command: argv[0], args: argv.slice(1) };
  }
  const request = JSON.parse(readFileSync(0, 'utf8'));
  if (!request || typeof request.command !== 'string' || !Array.isArray(request.args)) {
    throw new Error('stdin must hold {"command": string, "args": [string, ...]}');
  }
  return { command: request.command, args: request.args.map(String) };
}

/**
 * Main entry point
 */
function main() {
  try {
    const { command, args } = readRequest();
    let result;

    switch (command) {
      case 'keygen':
        if (args.length < 1 || args.length > 2) {
          throw new Error('keygen requires seedHex and optional paramSet argument');
        }
        result = keygen(args[0], args[1] || '1024');
        break;

      case 'encaps':
        if (args.length !== 1) {
          throw new Error('encaps requires publicKeyBase64 argument');
        }
        result = encaps(args[0]);
        break;

      case 'decaps':
        if (args.length !== 2) {
          throw new Error('decaps requires ciphertextBase64 and secretKeyBase64 arguments');
        }
        result = decaps(args[0], args[1]);
        break;

      case 'mldsa-sign':
        if (args.length !== 4) {
          throw new Error('mldsa-sign requires seedHex, messageBase64, rndHex and contextBase64 arguments');
        }
        result = mldsaSign(args[0], args[1], args[2], args[3]);
        break;

      default:
        throw new Error(`Unknown command: ${command}`);
    }

    // Output result as JSON
    console.log(JSON.stringify(result));
    process.exit(0);

  } catch (error) {
    console.error(JSON.stringify({
      error: error.message
    }));
    process.exit(1);
  }
}

// Run main function
main();
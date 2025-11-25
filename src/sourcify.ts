import * as https from 'https';

export async function lookupSignatures(selectors: string[], events: string[]): Promise<{ functions: Map<string, string>, events: Map<string, string> }> {
  const resultFunctions = new Map<string, string>();
  const resultEvents = new Map<string, string>();

  const uniqueSelectors = [...new Set(selectors)];
  const uniqueEvents = [...new Set(events)];

  // Process functions
  if (uniqueSelectors.length > 0) {
    const payload = uniqueSelectors.map(s => s.startsWith('0x') ? s : '0x' + s);
    const chunkSize = 20;
    for (let i = 0; i < payload.length; i += chunkSize) {
      const chunk = payload.slice(i, i + chunkSize);
      try {
        const signatures = await fetchBatch(chunk, 'function');
        if (signatures && signatures.ok && signatures.result && signatures.result.function) {
          for (const [selector, entries] of Object.entries(signatures.result.function)) {
            if (Array.isArray(entries) && entries.length > 0) {
              const entry = entries[0];
              const name = typeof entry === 'string' ? entry : entry.name;
              const cleanSelector = selector.replace('0x', '');
              resultFunctions.set(cleanSelector, name);
            }
          }
        }
      } catch (error) {
        console.error('Warning: Failed to fetch function signatures:', error);
      }
    }
  }

  // Process events
  if (uniqueEvents.length > 0) {
    const payload = uniqueEvents.map(s => s.startsWith('0x') ? s : '0x' + s);
    const chunkSize = 20;
    for (let i = 0; i < payload.length; i += chunkSize) {
      const chunk = payload.slice(i, i + chunkSize);
      try {
        // For events, we might need to query 'event' type or just the same lookup endpoint.
        // OpenChain docs say ?event=0x... for events.
        const signatures = await fetchBatch(chunk, 'event');
        if (signatures && signatures.ok && signatures.result && signatures.result.event) {
          for (const [hash, entries] of Object.entries(signatures.result.event)) {
            if (Array.isArray(entries) && entries.length > 0) {
              const entry = entries[0];
              const name = typeof entry === 'string' ? entry : entry.name;
              const cleanHash = hash.replace('0x', '');
              resultEvents.set(cleanHash, name);
            }
          }
        }
      } catch (error) {
        console.error('Warning: Failed to fetch event signatures:', error);
      }
    }
  }

  return { functions: resultFunctions, events: resultEvents };
}

function fetchBatch(items: string[], type: 'function' | 'event'): Promise<any> {
  return new Promise((resolve, reject) => {
    const paramName = type === 'function' ? 'function' : 'event';
    const params = items.join(',');
    const path = `/signature-database/v1/lookup?${paramName}=${params}`;

    const options = {
      hostname: 'api.openchain.xyz',
      port: 443,
      path: path,
      method: 'GET',
      headers: {
        'Accept': 'application/json'
      }
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
          try {
            const json = JSON.parse(data);
            resolve(json);
          } catch (e) {
            reject(e);
          }
        } else {
          resolve({});
        }
      });
    });

    req.on('error', (e) => reject(e));
    req.end();
  });
}

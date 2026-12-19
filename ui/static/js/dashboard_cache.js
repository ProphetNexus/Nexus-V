(function () {
  var CLIENT_TTL = {
    graph: 3 * 60 * 1000,
    cves: 2 * 60 * 1000,
    overview: 15 * 60 * 1000
  };
  var MAX_CACHE_ENTRIES = 250;
  var SESSION_PREFIX = "nexusv_cache_v1:";
  var responseCache = new Map();
  var inflightCache = new Map();

  function readSessionEntry(key) {
    try {
      var raw = window.sessionStorage.getItem(SESSION_PREFIX + key);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (!parsed || Date.now() > parsed.expiresAt) {
        window.sessionStorage.removeItem(SESSION_PREFIX + key);
        return null;
      }
      return parsed.value;
    } catch (e) {
      return null;
    }
  }

  function writeSessionEntry(key, value, ttlMs) {
    try {
      window.sessionStorage.setItem(
        SESSION_PREFIX + key,
        JSON.stringify({ value: value, expiresAt: Date.now() + ttlMs })
      );
    } catch (e) {
      /* Ignore quota or privacy-mode errors */
    }
  }

  function get(key, useSession) {
    var entry = responseCache.get(key);
    if (entry) {
      if (Date.now() > entry.expiresAt) {
        responseCache.delete(key);
      } else {
        return entry.value;
      }
    }
    if (useSession) {
      var sVal = readSessionEntry(key);
      if (sVal !== null) {
        set(key, sVal, CLIENT_TTL.overview, false);
        return sVal;
      }
    }
    return null;
  }

  function set(key, value, ttlMs, useSession) {
    if (responseCache.size >= MAX_CACHE_ENTRIES) {
      var oldestKey = responseCache.keys().next().value;
      responseCache.delete(oldestKey);
    }
    responseCache.set(key, { value: value, expiresAt: Date.now() + ttlMs });
    if (useSession) {
      writeSessionEntry(key, value, ttlMs);
    }
  }

  function clearByPrefix(prefix) {
    Array.from(responseCache.keys()).forEach(function (k) {
      if (!prefix || k.indexOf(prefix) === 0) {
        responseCache.delete(k);
      }
    });
    if (!prefix) {
      try {
        Object.keys(window.sessionStorage).forEach(function (sk) {
          if (sk.indexOf(SESSION_PREFIX) === 0) {
            window.sessionStorage.removeItem(sk);
          }
        });
      } catch (e) {
        /* Ignore */
      }
    }
  }

  async function fetchJson(cacheKey, ttlMs, requestFn, options) {
    var opts = options || {};
    var forceRefresh = Boolean(opts.forceRefresh);
    var useSession = Boolean(opts.useSession);

    if (!forceRefresh) {
      var hit = get(cacheKey, useSession);
      if (hit !== null) return hit;
    }
    if (inflightCache.has(cacheKey)) {
      return inflightCache.get(cacheKey);
    }
    var promise = (async function () {
      try {
        var data = await requestFn();
        set(cacheKey, data, ttlMs, useSession);
        return data;
      } finally {
        inflightCache.delete(cacheKey);
      }
    })();
    inflightCache.set(cacheKey, promise);
    return promise;
  }

  window.NexusVCache = {
    TTL: CLIENT_TTL,
    get: get,
    set: set,
    clearByPrefix: clearByPrefix,
    fetchJson: fetchJson
  };
})();
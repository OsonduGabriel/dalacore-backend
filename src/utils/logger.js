/**
 * Simple Logger Utility
 * Provides structured logging with different levels
 */

const LOG_LEVELS = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3
};

const DEFAULT_LEVEL = process.env.LOG_LEVEL || 'info';

class Logger {
  constructor(options = {}) {
    this.level = LOG_LEVELS[options.level] ?? LOG_LEVELS[DEFAULT_LEVEL];
    this.prefix = options.prefix || '';
    this.enableConsole = options.enableConsole !== false;
    this.enableJson = options.enableJson || false;
  }

  _log(level, message, meta = {}) {
    if (LOG_LEVELS[level] < this.level) return;
    
    const timestamp = new Date().toISOString();
    const logEntry = {
      timestamp,
      level: level.toUpperCase(),
      message,
      ...meta
    };
    
    if (this.prefix) {
      logEntry.prefix = this.prefix;
    }
    
    if (this.enableConsole) {
      if (this.enableJson) {
        console.log(JSON.stringify(logEntry));
      } else {
        const prefix = this.prefix ? `[${this.prefix}] ` : '';
        console.log(`${timestamp} ${level.toUpperCase()} ${prefix}${message}`, meta);
      }
    }
    
    return logEntry;
  }

  debug(message, meta) {
    return this._log('debug', message, meta);
  }

  info(message, meta) {
    return this._log('info', message, meta);
  }

  warn(message, meta) {
    return this._log('warn', message, meta);
  }

  error(message, meta) {
    return this._log('error', message, meta);
  }

  child(prefix) {
    return new Logger({
      level: Object.keys(LOG_LEVELS).find(k => LOG_LEVELS[k] === this.level),
      prefix: this.prefix ? `${this.prefix}:${prefix}` : prefix,
      enableConsole: this.enableConsole,
      enableJson: this.enableJson
    });
  }
}

/**
 * Create a logger instance
 * @param {Object} options - Logger options
 * @returns {Logger} Logger instance
 */
export function createLogger(options = {}) {
  return new Logger(options);
}

/**
 * Default logger instance
 */
export const logger = createLogger();

export default Logger;

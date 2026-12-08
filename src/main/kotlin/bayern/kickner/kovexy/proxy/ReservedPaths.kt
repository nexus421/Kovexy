package bayern.kickner.kovexy.proxy

/**
 * Prefix of Kovexy's own paths on every domain. Never forwarded to a backend. Nothing lives there today, every path
 * below it answers 404 ([ProxyHandler]), so a later feature can use it without taking a path from an app.
 */
const val RESERVED_PREFIX = "/.kovexy/"

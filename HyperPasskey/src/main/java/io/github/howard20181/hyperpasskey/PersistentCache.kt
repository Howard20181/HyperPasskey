package io.github.howard20181.hyperpasskey

import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import android.util.Log
import org.json.JSONArray
import org.luckypray.dexkit.DexKitCacheBridge
import org.luckypray.dexkit.annotations.DexKitExperimentalApi
import java.io.File
import java.util.concurrent.ConcurrentHashMap

@OptIn(DexKitExperimentalApi::class)
class PersistentCache(private val dbFile: File) : DexKitCacheBridge.Cache {
    private var db: SQLiteDatabase? = null
    private var dbFailed = false

    private val memoryValues = ConcurrentHashMap<String, String>()
    private val memoryLists = ConcurrentHashMap<String, List<String>>()

    @Synchronized
    private fun database(): SQLiteDatabase? {
        db?.let { if (it.isOpen) return it }
        if (dbFailed) return null

        var opened: SQLiteDatabase? = null
        try {
            dbFile.parentFile?.mkdirs()
            opened = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
            opened.enableWriteAheadLogging()
            opened.execSQL(
                "CREATE TABLE IF NOT EXISTS dexkit_cache (" +
                    "key TEXT PRIMARY KEY NOT NULL, " +
                    "value TEXT NOT NULL, " +
                    "is_list INTEGER NOT NULL)"
            )
            db = opened
            return opened
        } catch (tr: Throwable) {
            try {
                opened?.close()
            } catch (_: Throwable) {
            }
            dbFailed = true
            logError("persistent cache unavailable, falling back to memory: " + dbFile, tr)
            return null
        }
    }

    private fun logError(message: String, tr: Throwable) {
        Log.println(
            Log.ERROR,
            "HyperPasskeyCache",
            "I/$message\n" + Log.getStackTraceString(tr)
        )
    }

    override fun getString(key: String, default: String?): String? {
        val db = database()
        if (db != null) {
            try {
                db.rawQuery(
                    "SELECT value FROM dexkit_cache WHERE key = ? AND is_list = 0",
                    arrayOf(key)
                ).use { cursor ->
                    if (cursor.moveToFirst()) return cursor.getString(0)
                }
            } catch (tr: Throwable) {
                logError("getString failed for key=$key", tr)
            }
        }
        return memoryValues[key] ?: default
    }

    override fun putString(key: String, value: String) {
        memoryValues[key] = value
        val db = database() ?: return
        try {
            val values = ContentValues().apply {
                put("key", key)
                put("value", value)
                put("is_list", 0)
            }
            db.insertWithOnConflict(TABLE, null, values, SQLiteDatabase.CONFLICT_REPLACE)
        } catch (tr: Throwable) {
            logError("putString failed for key=$key", tr)
        }
    }

    override fun getStringList(key: String, default: List<String>?): List<String>? {
        val db = database()
        if (db != null) {
            try {
                db.rawQuery(
                    "SELECT value FROM dexkit_cache WHERE key = ? AND is_list = 1",
                    arrayOf(key)
                ).use { cursor ->
                    if (cursor.moveToFirst()) {
                        val array = JSONArray(cursor.getString(0))
                        val result = ArrayList<String>(array.length())
                        for (i in 0 until array.length()) {
                            result.add(array.getString(i))
                        }
                        return result
                    }
                }
            } catch (tr: Throwable) {
                logError("getStringList failed for key=$key", tr)
            }
        }
        return memoryLists[key] ?: default
    }

    override fun putStringList(key: String, value: List<String>) {
        memoryLists[key] = value.toList()
        val db = database() ?: return
        try {
            val array = JSONArray()
            for (item in value) {
                array.put(item)
            }
            val values = ContentValues().apply {
                put("key", key)
                put("value", array.toString())
                put("is_list", 1)
            }
            db.insertWithOnConflict(TABLE, null, values, SQLiteDatabase.CONFLICT_REPLACE)
        } catch (tr: Throwable) {
            logError("putStringList failed for key=$key", tr)
        }
    }

    override fun remove(key: String) {
        memoryValues.remove(key)
        memoryLists.remove(key)
        val db = database() ?: return
        try {
            db.delete(TABLE, "key = ?", arrayOf(key))
        } catch (tr: Throwable) {
            logError("remove failed for key=$key", tr)
        }
    }

    override fun getAllKeys(): Collection<String> {
        val keys = HashSet<String>()
        keys.addAll(memoryValues.keys)
        keys.addAll(memoryLists.keys)
        val db = database() ?: return keys
        try {
            db.rawQuery("SELECT key FROM dexkit_cache", null).use { cursor ->
                while (cursor.moveToNext()) {
                    keys.add(cursor.getString(0))
                }
            }
        } catch (tr: Throwable) {
            logError("getAllKeys failed", tr)
        }
        return keys
    }

    override fun clearAll() {
        memoryValues.clear()
        memoryLists.clear()
        val db = database() ?: return
        try {
            db.delete(TABLE, null, null)
        } catch (tr: Throwable) {
            logError("clearAll failed", tr)
        }
    }

    private companion object {
        const val TABLE = "dexkit_cache"
    }
}

package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.ProxyHandler
import java.io.DataInputStream
import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * No method on the proxy path grows over the size the JIT still compiles. HotSpot leaves methods with more than 8000
 * bytes of bytecode in the interpreter (`-XX:+DontCompileHugeMethods`, the default). `ProxyHandler.dispatch` had
 * 10576 bytes and ran interpreted on every request until it was split on 04.12.2026 (review of 03.12.2026, P3).
 */
class MethodSizeTest {
    /**
     * `code_length` of the `Code` attribute of every method in the class file [file] (JVM specification, chapter 4),
     * read directly, so no bytecode library is needed.
     */
    private fun methodSizes(file: File): Map<String, Int> = DataInputStream(file.inputStream().buffered()).use { input ->
        check(input.readInt() == 0xCAFEBABE.toInt()) { "$file is no class file" }
        input.readUnsignedShort()
        input.readUnsignedShort()
        val utf8 = HashMap<Int, String>()
        val poolSize = input.readUnsignedShort()
        var i = 1
        while (i < poolSize) {
            when (val tag = input.readUnsignedByte()) {
                1 -> utf8[i] = input.readUTF()
                3, 4 -> input.skipNBytes(4)
                5, 6 -> input.skipNBytes(8).also { i++ }
                7, 8, 16, 19, 20 -> input.skipNBytes(2)
                9, 10, 11, 12, 17, 18 -> input.skipNBytes(4)
                15 -> input.skipNBytes(3)
                else -> error("Unknown constant pool tag $tag in $file")
            }
            i++
        }
        input.skipNBytes(6)
        input.skipNBytes(2L * input.readUnsignedShort())
        fun skipAttributes() = repeat(input.readUnsignedShort()) {
            input.readUnsignedShort()
            input.skipNBytes(input.readInt().toLong())
        }
        repeat(input.readUnsignedShort()) {
            input.skipNBytes(6)
            skipAttributes()
        }
        buildMap {
            repeat(input.readUnsignedShort()) {
                input.readUnsignedShort()
                val name = utf8.getValue(input.readUnsignedShort())
                input.readUnsignedShort()
                repeat(input.readUnsignedShort()) {
                    val attribute = utf8.getValue(input.readUnsignedShort())
                    val length = input.readInt()
                    if (attribute == "Code") {
                        input.skipNBytes(4)
                        val codeLength = input.readInt()
                        put("${file.nameWithoutExtension}.$name", maxOf(codeLength, get("${file.nameWithoutExtension}.$name") ?: 0))
                        input.skipNBytes(length - 8L)
                    } else {
                        input.skipNBytes(length.toLong())
                    }
                }
            }
        }
    }

    @Test
    fun noMethodOfTheProxyPathIsTooLargeForTheJit(): Unit {
        val classes = File(ProxyHandler::class.java.protectionDomain.codeSource.location.toURI()).resolve("bayern/kickner/kovexy/proxy")
        val sizes = classes.listFiles { f -> f.extension == "class" }.orEmpty().flatMap { methodSizes(it).entries }
        val dispatch = sizes.firstOrNull { it.key == "ProxyHandler.dispatch" }
        assertTrue(dispatch != null && dispatch.value > 1000, "The test reads the proxy classes, dispatch: $dispatch")
        val tooLarge = sizes.filter { it.value > JIT_LIMIT }.map { "${it.key}: ${it.value} bytes" }
        assertTrue(tooLarge.isEmpty(), "Methods over $JIT_LIMIT bytes of bytecode run only in the interpreter: $tooLarge")
    }

    private companion object {
        /** HotSpot's `HugeMethodLimit`. */
        const val JIT_LIMIT = 8000
    }
}

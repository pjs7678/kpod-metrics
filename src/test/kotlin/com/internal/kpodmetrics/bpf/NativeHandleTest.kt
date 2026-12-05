package com.internal.kpodmetrics.bpf

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.assertThrows

class NativeHandleTest {

    @Test
    fun `register and validate handle`() {
        val registry = HandleRegistry()
        val handle = registry.register(0xDEADBEEFL)
        assertTrue(registry.isValid(handle))
    }

    @Test
    fun `invalidated handle is rejected`() {
        val registry = HandleRegistry()
        val handle = registry.register(0xDEADBEEFL)
        registry.invalidate(handle)
        assertFalse(registry.isValid(handle))
    }

    @Test
    fun `resolve returns native pointer for valid handle`() {
        val registry = HandleRegistry()
        val handle = registry.register(0xDEADBEEFL)
        assertEquals(0xDEADBEEFL, registry.resolve(handle))
    }

    @Test
    fun `resolve throws for invalidated handle`() {
        val registry = HandleRegistry()
        val handle = registry.register(0xDEADBEEFL)
        registry.invalidate(handle)
        assertThrows<BpfException> { registry.resolve(handle) }
    }

    @Test
    fun `concurrent register and resolve is safe`() {
        val registry = HandleRegistry()
        val handles = (1L..1000L).map { registry.register(it) }
        handles.parallelStream().forEach { h ->
            assertTrue(registry.isValid(h))
        }
    }

    @Test
    fun `every native call taking a BPF object pointer resolves the opaque handle first`() {
        // Dogfood crash: mapUsage passed the handle id (1, 2, ...) straight to C, which
        // dereferenced it as a struct bpf_obj_wrapper* -> SIGSEGV at address 0x1, agent crashloop.
        val src = java.io.File("src/main/kotlin/com/internal/kpodmetrics/bpf/BpfBridge.kt").readText()
        val objPtrNatives = Regex("""external fun (native\w+)\(\s*(?:objPtr|ptr): Long""")
            .findAll(src).map { it.groupValues[1] }.toSet() - "nativeOpenObject"
        assertTrue(objPtrNatives.contains("nativeMapUsage"), "pattern must see the object-pointer natives")
        for (fn in objPtrNatives) {
            for (call in Regex("""(?<!fun )$fn\(([^)]*)\)""").findAll(src)) {
                val arg = call.groupValues[1].substringBefore(',').trim()
                val resolved = arg.startsWith("handleRegistry.resolve(") ||
                    Regex("""val $arg = handleRegistry\.resolve\(""").containsMatchIn(src)
                assertTrue(resolved, "$fn is called with '$arg', not a resolved native pointer")
            }
        }
    }
}

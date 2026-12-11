package com.x.utils

import kotlinx.coroutines.CancellationException

fun Exception.rethrowIfCancellation() {
    if (this is CancellationException) throw this
}

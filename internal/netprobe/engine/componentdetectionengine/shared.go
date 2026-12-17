package componentdetectionengine

import "sync"

// Rules are immutable during scanning. Compile once for all EASM workers;
// each component detector still owns its contexts, rate budget and sessions.
var sharedXProbes = sync.OnceValues(NewXProbes)

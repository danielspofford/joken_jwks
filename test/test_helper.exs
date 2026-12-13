# The Tesla adapter mock for JokenJwks.HTTP.Tesla's tests (Mox with Tesla.Test,
# Tesla's recommended replacement for the deprecated Tesla.Mock).
Mox.defmock(JokenJwks.TeslaMock, for: Tesla.Adapter)

ExUnit.start()

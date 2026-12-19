"""Exact build aliases for reviewed storage fixes with unchanged parser output.

The complete source fingerprint must match an entry. Changing any parser, rule
evaluator or other fingerprinted file falls back to its new revision as usual.
Do not add a general bypass: frozen jobs and published coverage depend on this.
"""

# The requested-history writer deployed before the adaptive Search reader.
REQUESTED_HISTORY_REVISION = (
    "f0f2f4b113e6dc439def5e3783adc9326e21c989d43c3e0008fd084fb70f7882"
    "0941194bace8c6d6ea88b870ebf4361ccf3500155eb3e9d2de78b949883920c9"
)

TRIMMED_VALUE_REVISION = (
    "2a5fc881e0be523ffb82ed06cc3cbf77c0b558b8ee2489661b8e2b96a95b92dc"
    "5dcbe34eb545ae3439a68918375d1ee2bdf21243f8e45fa0f16eff35b566c7b8"
)

# COPY now skips absent source keys, preserving the previously intended empty
# field/tombstone semantics. Rules, parser output and stored formats are unchanged.
STORAGE_COMPATIBLE_REVISIONS = {
    # Compatible checkpoint recovery changes revision comparisons only.
    (
        "a8d34ec6041187039bd15c4ae7eaef549af36847bf511ea2320a8c1ef8d2d589"
        "dae1dcc3544e2a14f795ff6c659ce31ca42cb31b2be3651380f312f0875a232f"
    ): REQUESTED_HISTORY_REVISION,
    # 33a51b4 changed Kvrocks search reads only. It may already have written
    # its own fingerprint into frozen jobs and capture coverage.
    (
        "ec7f73c5483c2c7c8d03d60cfbc2b10bcfbe7c6b9b2d7b39b1a2126ffcb6e6c8"
        "fcefca30e237c8d18c188c6aa543592fce951f25f19db86459dead19a7faf488"
    ): REQUESTED_HISTORY_REVISION,
    # Web server name validation runs only when authoring rules. Existing
    # rule evaluation, frozen inputs and document coverage are identical.
    (
        "57384ed5e562e0af583d74cdc2cbd674a11f283ce9a6f431348e2a4dbb8a1907"
        "a8a6f31cf2207a5b4956820e0130c57a4c489d747a38808a12758ea0c9effdfc"
    ): (
        "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
        "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84"
    ),
    # Separate the document writer and criterion matching without changing
    # index writes, parser output, or published coverage.
    (
        "062af28e2dc324dfdd7b1928798bd20173128b689b2ac8a387e43791f375368d"
        "82c7331d87901f117db405b5287a5fb64ea45bab6dafd54d611ba458f2b6e258"
    ): (
        "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
        "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84"
    ),
    # Sharing the pattern scan dispatch preserves matching and stored coverage.
    (
        "65190a13e51d9ff705d0084163adc4d4ba8d2441a46279abc01fc55c5a26ce94"
        "91deaecf6ff4801ea0953d6052264b3ae581bbdadad1495721f5ad281f31c314"
    ): (
        "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
        "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84"
    ),
    # Reading already indexed requested names does not change document coverage.
    (
        "77156c54bf343a13d59111f7e28c1cc78ac51a33333518db2a639ae2ca6e0837"
        "0a1e098d7da325575a16a14b583a96ad5c0b7ac4e070268f9bd8ce6c7b0f5323"
    ): (
        "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
        "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84"
    ),
    # Batched search membership and UID lookups preserve indexed data.
    (
        "fc7a4346d84fd7796c8ca200f68c4836bddf3b03c5501d2417f0734a93446630"
        "0cf9d48593ebfa47854812f7d19c6f8fa04f40c1dbaf4b8975876502efc372de"
    ): (
        "c7f71270c04631abe0364e6994b0dc1ab94602780f4209162d41d84d4bcedfd5b3"
        "52305c66e21f2bf5de7fc2e10e13d3727fb32022abb9786ebb279ce550da84"
    ),
    # Scoped substring searches leave the parser and index format unchanged.
    (
        "81ac9361e7a07a147ae4e7d25a97278773043c666965530967d3fb10c09019c6a"
        "8be4d7588b361511ea65b3a383b853e575d1dfa97a0fce6205ab954b33c3acf"
    ): TRIMMED_VALUE_REVISION,
    # Prefix searches only change how read-side candidate keys are found.
    (
        "3059ff0f03a4366d89ab0a8dc348acf8f24350057814735063c89d093c5f04"
        "3689efa001f71f573cf897474d201e2cc88abe851c3bd8fc2f78ab01f85bbd84d5"
    ): TRIMMED_VALUE_REVISION,
    # Optional checkpoint counters do not affect candidate selection or data.
    (
        "64d7a8650bd9948c4b916d776d86e240f27f142a8fe37bd32ddb75a440e9c867"
        "534a446ade58c7667ee4d51535c4e9dfa89c47b79e4cce23b9c327eb97ed7510"
    ): TRIMMED_VALUE_REVISION,
    # Checking HTTP rule requirements when the plan is constructed preserves
    # the coverage decisions and checkpoints of the trimmed-value evaluator.
    (
        "4145b94240c99079cebded1ebf6df6768ee217655543c409dd3c9e932130a63d"
        "5eb1a8994641346c5cb860c551a1365b0b4b78d991467cbad4d961e129df57b2"
    ): TRIMMED_VALUE_REVISION,
    # RAM caching changes compilation frequency only. Frozen parser output,
    # contributions and the persisted revision format remain compatible.
    (
        "f0d8c0342efbcd4560ce245ae6266cc559048e260d8b28891d77e26c94aa5358"
        "0dd34bf0ea3f055f769efe0fa5c2f0c64a449e65767f3c66cdc1ebc94fbcd33a"
    ): (
        "a45819bf65c1334c10292103b5adf8fe9806c75e3f38ed02fa1c289211ad4946"
        "502d749b9d26a483ffe9100ddc68fe31564608ccbbd992aacdb537802d3984aa"
    ),
    # Adaptive live writes retain the journal format, parsed fields and rules.
    # An out-of-order replay now keeps the same date interval as the live write.
    (
        "68ea8e9982d35d0999686526a9f6b993ee3421370d963afa08e1ca131b591077"
        "53d372477c239847ad482aee660205d04cc462a7e716dca8bae8cc7d339b228f"
    ): (
        "a45819bf65c1334c10292103b5adf8fe9806c75e3f38ed02fa1c289211ad4946"
        "502d749b9d26a483ffe9100ddc68fe31564608ccbbd992aacdb537802d3984aa"
    ),
    # f535390 only enables ZREVRANGEBYSCORE in the generation read adapter.
    # All ten fingerprinted files otherwise match 7c0ce89 exactly. Preserve
    # its canonical revision (including the existing port-evidence alias).
    (
        "ea3f202f66030c12cc27abb497c9bc921f99d6640f82b8a33edc39499fde65ab5"
        "789d3e7075f0b0358e3037f80014ea3105d2abaedcf31f6385668f8cc11bd65"
    ): (
        "a45819bf65c1334c10292103b5adf8fe9806c75e3f38ed02fa1c289211ad4946"
        "502d749b9d26a483ffe9100ddc68fe31564608ccbbd992aacdb537802d3984aa"
    ),
    # Port evidence adds independent keys without changing normalized fields
    # or the inputs required to resume a frozen reconciliation job.
    (
        "bc67ba095b9656836597a6bba3076a0e1183a4833005ab6bdf44cddb6be5d4a2"
        "828b286177f690a580fa30c8384d085f21d11c1034f037011fde04b511c261d1"
    ): (
        "a45819bf65c1334c10292103b5adf8fe9806c75e3f38ed02fa1c289211ad4946"
        "502d749b9d26a483ffe9100ddc68fe31564608ccbbd992aacdb537802d3984aa"
    ),
    # Selective incremental reparsing preserves the parsed fields, tag rules
    # and frozen generation format of the reviewed build.
    (
        "2df92127dd3340f12a059e02d6faa05d9ef10c0857467d63487b72d24da61923"
        "498d08b7114b84265e0a0dac1e6f848bfa556468e48e4e428fbc4e52d24aae82"
    ): (
        "9080e1b7959c0ce42eec1037a148eadc37e3a876f3d144545dada298030f14c1"
        "91b7aec177f3bedcafeaf44b39d1ee96c79b5377cc5b62a0488b7f9c24e539d0"
    ),
    # Retag supersession and timestamp-ordered batches retain existing frozen
    # jobs and coverage. Parser output and rule evaluation are unchanged.
    (
        "ba5c40e8e63b5cdaef03abaae86f1dd161a8bc836555d5e3dd4571c2924eef06"
        "0b5cd6281819290e9e71aaa9fb29ad5371520ad8caa288b1a6f577534ea6ca7e"
    ): (
        "9080e1b7959c0ce42eec1037a148eadc37e3a876f3d144545dada298030f14c1"
        "91b7aec177f3bedcafeaf44b39d1ee96c79b5377cc5b62a0488b7f9c24e539d0"
    ),
    # Live ingestion journals the rule revision without changing extraction or
    # the meaning of previously frozen inputs. Admit both reviewed source trees.
    (
        "348caf6d5f5a3f57c78e8a20590bc353eb01c270349ba979d4eb6ee218480fe4"
        "09cb19db911c98b0fd229bb9b9951ff2e47f196aac69410d0ccaa458b6bf3632"
    ): (
        "4688dea5f2a4e2dd26ebbd0c09716b1e85dea2616c37a7ae793d412a71c9fba2"
        "4ed639cd8dd83c03baf784ce67023cd8967322d286fcd067bbe14fef0e8a12c5"
    ),
    (
        "c7940fc7f108ef7cde70b7649c28a9a105d16b675a4ff522163f0a8cdc541172"
        "599b6da031455694040fbe2059533b41bb42eee87a24eb2c8d2658a0afc5eb16"
    ): (
        "97e75600ecf019651e1878d839ca5b52643d612a48e40f5e74f99c9ad3990743"
        "d691c2e5ea4a296d23b10810397c01990df0538cdcff0cbf1391c34d7bd3e3c3"
    ),
    (
        "a15d58e516d701c284361138b729c3d0f64f02437b8c1be5ed63b00452dbf9b923"
        "a98bcacb722f26fde4194277173ff1d6ccd195099ebcb467a0d20d1fdce31f"
    ): (
        "0b328bca199730c3db289ebc6a7ea7ad835418f48b32102006d186c7622032f907"
        "2408cadd38b2be55a4e1b479bd0b9c6790d1a645f6beab70f4d0e996342509"
    ),
}


def compatible_code_revision(revision):
    """Keep frozen work resumable only for an explicitly reviewed whole build."""
    return STORAGE_COMPATIBLE_REVISIONS.get(revision, revision)


def same_parser_code(left, right):
    """Compare persisted snapshots without rewriting their frozen revisions."""
    return compatible_code_revision(left) == compatible_code_revision(right)

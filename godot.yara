private rule is_pe {
	condition:
		uint16be(0) == 0x4d5a and
		uint32be(uint32(0x3c)) == 0x50450000
}

private rule is_elf {
	condition:
		uint32be(0) == 0x7f454c46
}

private rule is_macho {
	condition:
		uint32be(0) == 0xfeedface or 
		uint32be(0) == 0xcefaedfe or
		uint32be(0) == 0xfeedfacf or
		uint32be(0) == 0xcffaedfe or
		uint32be(0) == 0xcafebabe or
		uint32be(0) == 0xbebafeca
}

private rule is_executable {
	condition:
		is_pe or is_elf or is_macho
}

rule godot {
	meta: 
		description = "Game made with Godot engine"

	strings:
		$s = "godot"

	condition:
		is_executable and
		#s >= 15
}
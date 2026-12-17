package desync

// Presets are derived from zapret's Turkish ISP settings; tune tries them in order.
var Presets = withVoice([]Strategy{
	{Name: "tt", Fake: true, Fooling: "ttl", TTL: 4},
	{Name: "tt-alt", Fake: true, Fooling: "ttl", TTL: 3},
	{Name: "superonline", Fake: true, Fooling: "md5sig"},
	{Name: "vodafone", Split: 2},
	{Name: "nofake", Split: 2, Disorder: true},
	{Name: "fake-split", Fake: true, Fooling: "ttl", TTL: 4, Split: 2},
	{Name: "badsum-split", Fake: true, Fooling: "badsum", Split: 2},
	{Name: "sni-split", SplitSNI: true},
})

func withVoice(list []Strategy) []Strategy {
	for i := range list {
		list[i].VoiceFake, list[i].VoiceTTL, list[i].Repeats = true, 4, 6
	}
	return list
}

func PresetByName(name string) (Strategy, bool) {
	for _, s := range Presets {
		if s.Name == name {
			return s, true
		}
	}
	return Strategy{}, false
}

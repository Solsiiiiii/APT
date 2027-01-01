// Declaration of the level export from the game to the simulator.

#pragma once
#include "../sim/world.hpp"

#include <Geode/Geode.hpp>

#include <filesystem>
#include <string>

namespace ap {

    sim::World buildWorld(PlayLayer* pl, bool process = true);
    sim::World beginWorldSnapshot(PlayLayer* pl);
    void appendWorldSnapshotChunk(PlayLayer* pl, sim::World& world, size_t begin, size_t end);
    void finishWorldSnapshot(PlayLayer* pl, sim::World& world);
    void processWorld(sim::World& world);
    void finalizeWorld(PlayLayer* pl, sim::World& world);

    void applyAreaRandom(PlayLayer* pl);
    void forgetAreaRandom();

    geode::Result<std::filesystem::path> writeWorld(sim::World const& w, PlayLayer* pl, std::filesystem::path const& dir, std::string const& tag);

}

"use client";

import { useMemo, useRef } from "react";
import { OrbitControls } from "@react-three/drei";
import { Canvas, useFrame } from "@react-three/fiber";
import * as THREE from "three";

const THREAT_NODES: Array<[number, number, number]> = [
  [1.15, 0.72, 0.65],
  [-1.08, 0.84, 0.56],
  [0.52, -1.12, 0.78],
  [-0.86, -0.75, -0.82],
  [1.24, -0.28, -0.71],
  [-0.28, 1.32, -0.45],
];

function GlobeCore() {
  const groupRef = useRef<THREE.Group>(null);
  const ringRef = useRef<THREE.Mesh>(null);

  const dotPositions = useMemo(() => {
    const count = 260;
    const positions = new Float32Array(count * 3);
    const phi = Math.PI * (3 - Math.sqrt(5));
    const radius = 1.48;

    for (let i = 0; i < count; i += 1) {
      const y = 1 - (i / (count - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const theta = phi * i;
      positions[i * 3] = Math.cos(theta) * r * radius;
      positions[i * 3 + 1] = y * radius;
      positions[i * 3 + 2] = Math.sin(theta) * r * radius;
    }
    return positions;
  }, []);

  useFrame((_, delta) => {
    if (groupRef.current) {
      groupRef.current.rotation.y += delta * 0.22;
    }
    if (ringRef.current) {
      ringRef.current.rotation.z += delta * 0.18;
    }
  });

  return (
    <group ref={groupRef}>
      {/* Wireframe cyber globe */}
      <mesh>
        <sphereGeometry args={[1.45, 24, 24]} />
        <meshBasicMaterial color="#00D9FF" wireframe transparent opacity={0.18} />
      </mesh>

      {/* Inner core */}
      <mesh>
        <sphereGeometry args={[1.38, 24, 24]} />
        <meshBasicMaterial color="#0D1424" transparent opacity={0.82} />
      </mesh>

      {/* Fibonacci telemetry points */}
      <points>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" args={[dotPositions, 3]} />
        </bufferGeometry>
        <pointsMaterial color="#00D9FF" size={0.032} sizeAttenuation />
      </points>

      {/* Orbital defense ring */}
      <mesh ref={ringRef} rotation={[Math.PI / 3, 0.35, 0]}>
        <torusGeometry args={[1.82, 0.014, 12, 90]} />
        <meshBasicMaterial color="#6366F1" transparent opacity={0.65} />
      </mesh>

      {/* Active sensor nodes */}
      {THREAT_NODES.map((pos, idx) => (
        <mesh key={idx} position={pos}>
          <sphereGeometry args={[0.055, 12, 12]} />
          <meshBasicMaterial color={idx % 2 === 0 ? "#00D9FF" : "#EF4444"} />
        </mesh>
      ))}
    </group>
  );
}

export default function SecurityGlobeCanvas() {
  return (
    <Canvas
      camera={{ position: [0, 0.4, 4.3], fov: 44 }}
      dpr={[1, 1.5]}
      gl={{ antialias: true, alpha: true }}
    >
      <ambientLight intensity={0.7} />
      <GlobeCore />
      <OrbitControls enableZoom={false} enablePan={false} autoRotate={false} />
    </Canvas>
  );
}

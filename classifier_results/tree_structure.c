// Decision Tree Structure
// Nodes: 31
// Max Depth: 8
// Accuracy: 99.91%

if (features[2] <= 0.001798) {
  if (features[1] <= 0.000104) {
    if (features[0] <= 0.001282) {
      if (features[15] <= 0.002136) {
        if (features[2] <= 0.000257) {
          return BENIGN;  // Leaf
        } else {
          return BENIGN;  // Leaf
        }
      } else {
        return BENIGN;  // Leaf
      }
    } else {
      if (features[0] <= 0.971411) {
        if (features[0] <= 0.422038) {
          if (features[0] <= 0.369125) {
            return BENIGN;  // Leaf
          } else {
            return BENIGN;  // Leaf
          }
        } else {
          return BENIGN;  // Leaf
        }
      } else {
        return BENIGN;  // Leaf
      }
    }
  } else {
    if (features[8] <= 0.015639) {
      if (features[3] <= 0.002414) {
        if (features[15] <= 0.002809) {
          return DDoS;  // Leaf
        } else {
          if (features[1] <= 0.000322) {
            if (features[1] <= 0.000137) {
              return DDoS;  // Leaf
            } else {
              if (features[13] <= 0.024191) {
                return DDoS;  // Leaf
              } else {
                return DDoS;  // Leaf
              }
            }
          } else {
            if (features[8] <= 0.000488) {
              return DDoS;  // Leaf
            } else {
              return DDoS;  // Leaf
            }
          }
        }
      } else {
        return DDoS;  // Leaf
      }
    } else {
      return DDoS;  // Leaf
    }
  }
} else {
  return BENIGN;  // Leaf
}
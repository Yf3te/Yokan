'use client';

import React, { createContext, useContext, useState, useEffect, ReactNode } from 'react';

// 🔥 工具管理页面状态
export interface ToolPageState {
  searchText: string;
  selectedModule: string;
  selectedType: string;
  pagination: {
    current: number;
    pageSize: number;
    total: number;
  };
}

// 🔥 项目管理页面状态
export interface ProjectPageState {
  searchText: string;
  statusFilter: string;
  pagination: {
    current: number;
    pageSize: number;
    total: number;
  };
}

// 🔥 攻击链管理页面状态
export interface AttackChainPageState {
  searchText: string;
  selectedChainId: number | null;
  editingChain: any | null;
}

// 🔥 资产管理页面状态
export interface AssetPageState {
  searchText: string;
  assetType: string;
  pagination: {
    current: number;
    pageSize: number;
    total: number;
  };
}

interface GlobalStateContextType {
  // 工具管理状态
  toolPageState: ToolPageState;
  setToolPageState: React.Dispatch<React.SetStateAction<ToolPageState>>;
  
  // 项目管理状态
  projectPageState: ProjectPageState;
  setProjectPageState: React.Dispatch<React.SetStateAction<ProjectPageState>>;
  
  // 攻击链管理状态
  attackChainPageState: AttackChainPageState;
  setAttackChainPageState: React.Dispatch<React.SetStateAction<AttackChainPageState>>;
  
  // 资产管理状态
  assetPageState: AssetPageState;
  setAssetPageState: React.Dispatch<React.SetStateAction<AssetPageState>>;
}

const GlobalStateContext = createContext<GlobalStateContextType | undefined>(undefined);

const TOOL_PAGE_STATE_KEY = 'yokan_tool_page_state';
const PROJECT_PAGE_STATE_KEY = 'yokan_project_page_state';
const ATTACK_CHAIN_PAGE_STATE_KEY = 'yokan_attack_chain_page_state';
const ASSET_PAGE_STATE_KEY = 'yokan_asset_page_state';

export const useGlobalState = () => {
  const context = useContext(GlobalStateContext);
  if (!context) {
    throw new Error('useGlobalState must be used within a GlobalStateProvider');
  }
  return context;
};

interface GlobalStateProviderProps {
  children: ReactNode;
}

export const GlobalStateProvider: React.FC<GlobalStateProviderProps> = ({ children }) => {
  // 🔥 工具管理状态
  const [toolPageState, setToolPageState] = useState<ToolPageState>(() => {
    if (typeof window !== 'undefined') {
      try {
        const cached = sessionStorage.getItem(TOOL_PAGE_STATE_KEY);
        if (cached) {
          console.log('📦 从 sessionStorage 恢复工具管理状态');
          return JSON.parse(cached);
        }
      } catch (error) {
        console.error('❌ 恢复工具管理状态失败:', error);
      }
    }
    return {
      searchText: '',
      selectedModule: 'all',
      selectedType: 'all',
      pagination: {
        current: 1,
        pageSize: 20,
        total: 0
      }
    };
  });

  // 🔥 项目管理状态
  const [projectPageState, setProjectPageState] = useState<ProjectPageState>(() => {
    if (typeof window !== 'undefined') {
      try {
        const cached = sessionStorage.getItem(PROJECT_PAGE_STATE_KEY);
        if (cached) {
          console.log('📦 从 sessionStorage 恢复项目管理状态');
          return JSON.parse(cached);
        }
      } catch (error) {
        console.error('❌ 恢复项目管理状态失败:', error);
      }
    }
    return {
      searchText: '',
      statusFilter: 'all',
      pagination: {
        current: 1,
        pageSize: 10,
        total: 0
      }
    };
  });

  // 🔥 攻击链管理状态
  const [attackChainPageState, setAttackChainPageState] = useState<AttackChainPageState>(() => {
    if (typeof window !== 'undefined') {
      try {
        const cached = sessionStorage.getItem(ATTACK_CHAIN_PAGE_STATE_KEY);
        if (cached) {
          console.log('📦 从 sessionStorage 恢复攻击链管理状态');
          return JSON.parse(cached);
        }
      } catch (error) {
        console.error('❌ 恢复攻击链管理状态失败:', error);
      }
    }
    return {
      searchText: '',
      selectedChainId: null,
      editingChain: null
    };
  });

  // 🔥 资产管理状态
  const [assetPageState, setAssetPageState] = useState<AssetPageState>(() => {
    if (typeof window !== 'undefined') {
      try {
        const cached = sessionStorage.getItem(ASSET_PAGE_STATE_KEY);
        if (cached) {
          console.log('📦 从 sessionStorage 恢复资产管理状态');
          return JSON.parse(cached);
        }
      } catch (error) {
        console.error('❌ 恢复资产管理状态失败:', error);
      }
    }
    return {
      searchText: '',
      assetType: 'all',
      pagination: {
        current: 1,
        pageSize: 20,
        total: 0
      }
    };
  });

  // 🔥 自动保存工具管理状态
  useEffect(() => {
    if (typeof window !== 'undefined') {
      try {
        sessionStorage.setItem(TOOL_PAGE_STATE_KEY, JSON.stringify(toolPageState));
        console.log('💾 工具管理状态已保存');
      } catch (error) {
        console.error('❌ 保存工具管理状态失败:', error);
      }
    }
  }, [toolPageState]);

  // 🔥 自动保存项目管理状态
  useEffect(() => {
    if (typeof window !== 'undefined') {
      try {
        sessionStorage.setItem(PROJECT_PAGE_STATE_KEY, JSON.stringify(projectPageState));
        console.log('💾 项目管理状态已保存');
      } catch (error) {
        console.error('❌ 保存项目管理状态失败:', error);
      }
    }
  }, [projectPageState]);

  // 🔥 自动保存攻击链管理状态
  useEffect(() => {
    if (typeof window !== 'undefined') {
      try {
        sessionStorage.setItem(ATTACK_CHAIN_PAGE_STATE_KEY, JSON.stringify(attackChainPageState));
        console.log('💾 攻击链管理状态已保存');
      } catch (error) {
        console.error('❌ 保存攻击链管理状态失败:', error);
      }
    }
  }, [attackChainPageState]);

  // 🔥 自动保存资产管理状态
  useEffect(() => {
    if (typeof window !== 'undefined') {
      try {
        sessionStorage.setItem(ASSET_PAGE_STATE_KEY, JSON.stringify(assetPageState));
        console.log('💾 资产管理状态已保存');
      } catch (error) {
        console.error('❌ 保存资产管理状态失败:', error);
      }
    }
  }, [assetPageState]);

  const value: GlobalStateContextType = {
    toolPageState,
    setToolPageState,
    projectPageState,
    setProjectPageState,
    attackChainPageState,
    setAttackChainPageState,
    assetPageState,
    setAssetPageState,
  };

  return (
    <GlobalStateContext.Provider value={value}>
      {children}
    </GlobalStateContext.Provider>
  );
};




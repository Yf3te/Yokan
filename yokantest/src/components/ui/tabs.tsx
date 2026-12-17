'use client';

import React, { useState, ReactNode, createContext, useContext } from 'react';

interface TabsProps {
  defaultValue: string;
  className?: string;
  children: ReactNode;
}

interface TabsListProps {
  className?: string;
  children: ReactNode;
}

interface TabsTriggerProps {
  value: string;
  className?: string;
  children: ReactNode;
  onClick?: () => void;
}

interface TabsContentProps {
  value: string;
  className?: string;
  children: ReactNode;
}

// Context to share the active tab value
const TabContext = createContext<{
  activeTab: string;
  setActiveTab: (value: string) => void;
}>({
  activeTab: '',
  setActiveTab: () => {},
});

export function Tabs({ defaultValue, className = '', children }: TabsProps) {
  const [activeTab, setActiveTab] = useState(defaultValue);
  
  return (
    <TabContext.Provider value={{ activeTab, setActiveTab }}>
      <div className={className}>{children}</div>
    </TabContext.Provider>
  );
}

export function TabsList({ className = '', children }: TabsListProps) {
  return (
    <div className={`flex space-x-2 ${className}`}>
      {children}
    </div>
  );
}

export function TabsTrigger({ value, className = '', children }: TabsTriggerProps) {
  const { activeTab, setActiveTab } = useContext(TabContext);
  
  const isActive = activeTab === value;
  const baseClasses = 'px-4 py-2 rounded-md cursor-pointer text-sm font-medium';
  const activeClasses = isActive 
    ? 'bg-blue-600 text-white' 
    : 'bg-gray-100 text-gray-700 hover:bg-gray-200';
  
  return (
    <div 
      className={`${baseClasses} ${activeClasses} ${className}`}
      onClick={() => setActiveTab(value)}
    >
      {children}
    </div>
  );
}

export function TabsContent({ value, className = '', children }: TabsContentProps) {
  const { activeTab } = useContext(TabContext);
  
  if (activeTab !== value) {
    return null;
  }
  
  return <div className={className}>{children}</div>;
} 
